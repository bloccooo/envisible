use crate::{
    crypto::{
        compute_key_mac, decrypt_field, derive_invite_key, encrypt_field, generate_dek,
        get_public_key, unwrap_dek, verify_invite_mac, verify_key_mac, wrap_dek,
    },
    error::{Error, Result},
    vault_document::{Invite, Member, VaultDocument},
};
use std::time::{SystemTime, UNIX_EPOCH};
use automerge::AutoCommit;
use autosurgeon::{hydrate, reconcile};
use base64::{engine::general_purpose::STANDARD as B64, Engine};

/// Remove a member and rotate the DEK so they can no longer decrypt secrets.
/// Returns the new DEK — callers must update their session accordingly.
pub fn remove_member(
    doc: &mut AutoCommit,
    current_dek: &[u8; 32],
    member_id: &str,
) -> Result<[u8; 32]> {
    let mut vault_doc: VaultDocument = hydrate(doc)?;

    if !vault_doc.members.contains_key(member_id) {
        return Err(Error::Other(format!("member not found: {member_id}")));
    }

    if let Some(removed) = vault_doc.members.remove(member_id) {
        // Revoke the invite they registered with, if it's still open.
        if !removed.invite_nonce.is_empty() {
            vault_doc.invites.remove(&removed.invite_nonce);
        }
    }
    let new_dek = rotate_dek_in_state(&mut vault_doc, current_dek)?;
    reconcile(doc, &vault_doc)?;
    Ok(new_dek)
}

/// Manually rotate the DEK without removing any member.
/// Returns the new DEK — callers must update their session accordingly.
pub fn rotate_dek(doc: &mut AutoCommit, current_dek: &[u8; 32]) -> Result<[u8; 32]> {
    let mut vault_doc: VaultDocument = hydrate(doc)?;
    let new_dek = rotate_dek_in_state(&mut vault_doc, current_dek)?;
    reconcile(doc, &vault_doc)?;
    Ok(new_dek)
}

/// Core rotation logic: decrypt all secrets, generate a new DEK, re-encrypt
/// secrets and re-wrap the DEK for all active members in `state`.
/// Returns the new DEK.
fn rotate_dek_in_state(vault_doc: &mut VaultDocument, current_dek: &[u8; 32]) -> Result<[u8; 32]> {
    // Decrypt all secrets with the current DEK.
    // Store as (id, name, value, description, tags_json).
    let plaintexts: Vec<(String, String, String, String, String)> = vault_doc
        .secrets
        .values()
        .map(|s| {
            Ok((
                s.id.clone(),
                decrypt_field(&s.name, current_dek)?,
                decrypt_field(&s.value, current_dek)?,
                decrypt_field(&s.description, current_dek)?,
                decrypt_field(&s.tags, current_dek)?,
            ))
        })
        .collect::<Result<_>>()?;

    let new_dek = generate_dek();

    // Re-encrypt all secrets with the new DEK.
    for (id, name, value, description, tags_json) in &plaintexts {
        let secret = vault_doc.secrets.get_mut(id).expect("secret must exist");
        secret.name = encrypt_field(name, &new_dek)?;
        secret.value = encrypt_field(value, &new_dek)?;
        secret.description = encrypt_field(description, &new_dek)?;
        secret.tags = encrypt_field(tags_json, &new_dek)?;
    }

    // Re-encrypt open invite keys. An entry that no longer decrypts is useless
    // to everyone, so drop it rather than failing the rotation.
    vault_doc.invites.retain(|_, invite| {
        match decrypt_field(&invite.invite_key, current_dek)
            .and_then(|plain| encrypt_field(&plain, &new_dek))
        {
            Ok(reencrypted) => {
                invite.invite_key = reencrypted;
                true
            }
            Err(_) => false,
        }
    });

    // Re-wrap the new DEK for every remaining active member.
    // Pending members (empty wrapped_dek) are left pending — they need
    // to be re-granted by an active member using the new DEK.
    for member in vault_doc.members.values_mut() {
        if member.wrapped_dek.is_empty() {
            continue;
        }
        let pub_key_bytes = B64
            .decode(&member.public_key)
            .map_err(|_| Error::DecryptionFailed)?;
        let pub_key: [u8; 32] = pub_key_bytes
            .try_into()
            .map_err(|_| Error::DecryptionFailed)?;
        member.wrapped_dek = wrap_dek(&new_dek, &pub_key)?;
        // Refresh the key MAC so it remains valid under the new DEK
        if !member.key_mac.is_empty() {
            member.key_mac = compute_key_mac(
                &new_dek,
                &member.id,
                &member.public_key,
                &member.signing_key,
            );
        }
    }

    Ok(new_dek)
}

// --- Invites ---

/// Open invites older than this are pruned when a new invite is recorded.
/// The inviter can still grant after that (their key re-derives the invite key).
pub const INVITE_RECORD_TTL_SECS: u64 = 30 * 24 * 60 * 60;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn invite_plaintext(nonce_b64: &str, invite_priv: &[u8; 32]) -> String {
    format!("{nonce_b64}:{}", B64.encode(invite_priv))
}

/// Record an invite in the vault so any active member can verify the invitee.
/// The invite private key is stored encrypted under the DEK. Also prunes
/// records older than `INVITE_RECORD_TTL_SECS`.
pub fn record_invite(
    doc: &mut AutoCommit,
    dek: &[u8; 32],
    inviter_id: &str,
    nonce_b64: &str,
    invite_priv: &[u8; 32],
) -> Result<()> {
    let mut vault_doc: VaultDocument = hydrate(doc)?;
    let now = now_secs();
    vault_doc
        .invites
        .retain(|_, inv| now.saturating_sub(inv.created_at) < INVITE_RECORD_TTL_SECS);
    vault_doc.invites.insert(
        nonce_b64.to_string(),
        Invite {
            nonce: nonce_b64.to_string(),
            inviter_id: inviter_id.to_string(),
            invite_key: encrypt_field(&invite_plaintext(nonce_b64, invite_priv), dek)?,
            created_at: now,
        },
    );
    reconcile(doc, &vault_doc)?;
    Ok(())
}

/// Look up and decrypt the invite private key recorded for `nonce_b64`.
/// Ok(None) if there is no record. Err if a record exists but is invalid
/// (wrong DEK, tampered, or moved from another nonce).
pub fn recorded_invite_key(
    vault_doc: &VaultDocument,
    dek: &[u8; 32],
    nonce_b64: &str,
) -> Result<Option<[u8; 32]>> {
    let Some(invite) = vault_doc.invites.get(nonce_b64) else {
        return Ok(None);
    };
    let plain = decrypt_field(&invite.invite_key, dek)?;
    let key_b64 = plain
        .strip_prefix(nonce_b64)
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or(Error::DecryptionFailed)?;
    let key: [u8; 32] = B64
        .decode(key_b64)
        .map_err(|_| Error::DecryptionFailed)?
        .try_into()
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(Some(key))
}

/// Verify a pending member's invite MAC before granting them access.
///
/// Uses the invite record in the vault when there is one, so any active member
/// can grant. Without a record (invites created before records existed, or
/// pruned ones) it falls back to re-deriving the invite key from
/// `my_private_key`, which only works if the caller created the invite.
/// Members without an invite MAC (old invite flow) pass unchecked.
pub fn verify_pending_member(
    vault_doc: &VaultDocument,
    dek: &[u8; 32],
    my_private_key: &[u8; 32],
    member: &Member,
) -> Result<()> {
    if member.invite_mac.is_empty() || member.invite_nonce.is_empty() {
        return Ok(());
    }
    let pub_key: [u8; 32] = B64
        .decode(&member.public_key)
        .map_err(|_| Error::DecryptionFailed)?
        .try_into()
        .map_err(|_| Error::DecryptionFailed)?;
    let verify = |invite_priv: &[u8; 32]| {
        verify_invite_mac(
            invite_priv,
            &pub_key,
            &member.id,
            &member.public_key,
            &member.signing_key,
            &member.invite_mac,
        )
    };

    if let Some(invite_priv) = recorded_invite_key(vault_doc, dek, &member.invite_nonce)? {
        return verify(&invite_priv);
    }

    let nonce = B64
        .decode(&member.invite_nonce)
        .map_err(|_| Error::InvalidInviteLink)?;
    let derived = derive_invite_key(my_private_key, &nonce)?;
    verify(&derived).map_err(|_| Error::InviteRecordMissing(member.id.clone()))
}

/// Remove the invite record for `nonce_b64` (after a successful grant),
/// so the same token can't be used to get granted again by another member.
pub fn consume_invite(doc: &mut AutoCommit, nonce_b64: &str) -> Result<()> {
    let mut vault_doc: VaultDocument = hydrate(doc)?;
    if vault_doc.invites.remove(nonce_b64).is_some() {
        reconcile(doc, &vault_doc)?;
    }
    Ok(())
}

// --- Existing membership ---

/// Whether a member id is already in the vault, and with what access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Membership {
    /// Not in the member list.
    None,
    /// Registered but not yet granted (no wrapped DEK).
    Pending,
    /// Granted access (has a wrapped DEK).
    Active,
}

pub fn membership(vault_doc: &VaultDocument, member_id: &str) -> Membership {
    match vault_doc.members.get(member_id) {
        None => Membership::None,
        Some(m) if m.wrapped_dek.is_empty() => Membership::Pending,
        Some(_) => Membership::Active,
    }
}

/// Check that `private_key` belongs to active member `member_id`: its public
/// key matches the stored one, it unwraps the DEK, and the key MAC (when set)
/// verifies under that DEK. Used to restore access on a device without
/// re-registering, which would reset the member to pending.
pub fn verify_active_member_key(
    vault_doc: &VaultDocument,
    member_id: &str,
    private_key: &[u8; 32],
) -> Result<()> {
    let member = vault_doc.members.get(member_id).ok_or(Error::NotAMember)?;
    if member.wrapped_dek.is_empty() {
        return Err(Error::AccessPending);
    }
    if B64.encode(get_public_key(private_key)) != member.public_key {
        return Err(Error::DecryptionFailed);
    }
    let dek = unwrap_dek(&member.wrapped_dek, private_key)?;
    if !member.key_mac.is_empty() {
        verify_key_mac(
            &dek,
            &member.id,
            &member.public_key,
            &member.signing_key,
            &member.key_mac,
        )?;
    }
    Ok(())
}
