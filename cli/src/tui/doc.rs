use std::collections::{HashMap, HashSet};

use automerge::AutoCommit;
use autosurgeon::{hydrate, reconcile};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use lib::{
    crypto::{compute_key_mac, encrypt_field, wrap_dek, Session},
    error::{Error, Result},
    members::{consume_invite, record_invite, remove_member, rotate_dek, verify_pending_member},
    secrets::list_secrets,
    vault_document::VaultDocument,
};

use super::state::{Member, Secret, State};

/// Returns true if new_state requires a doc mutation (vs a footer-only update).
pub fn is_doc_change(old: &State, new: &State) -> bool {
    new.rotate_dek
        || new.new_invite.is_some()
        || !new.pending_grants.is_empty()
        || old.secrets != new.secrets
        || old.members.len() != new.members.len()
        || old
            .members
            .iter()
            .zip(new.members.iter())
            .any(|(o, n)| o.id != n.id)
}

/// Apply the doc changes implied by new_state and return the re-derived canonical State.
/// The caller is responsible for restoring the footer from new_state.
pub fn apply_set_state(
    doc: &mut AutoCommit,
    session: &mut Session,
    old: &State,
    new: &State,
) -> Result<State> {
    // ── New invite: store its key encrypted under the DEK ─────────────────────
    if let Some(invite) = &new.new_invite {
        record_invite(
            doc,
            &session.dek,
            &invite.inviter_id,
            &invite.nonce,
            &invite.invite_priv,
        )?;
        return Ok(derive_state(doc, session, new));
    }

    // ── DEK rotation (lib handles full re-encryption internally) ──────────────
    if new.rotate_dek {
        let new_dek = rotate_dek(doc, &session.dek)?;
        session.dek = new_dek;
        return Ok(derive_state(doc, session, new));
    }

    // ── Member removal (triggers internal DEK rotation) ───────────────────────
    let removed: Vec<String> = old
        .members
        .iter()
        .filter(|m| !new.members.iter().any(|nm| nm.id == m.id))
        .map(|m| m.id.clone())
        .collect();
    if !removed.is_empty() {
        for id in &removed {
            let new_dek = remove_member(doc, &session.dek, id)?;
            session.dek = new_dek;
        }
        return Ok(derive_state(doc, session, new));
    }

    // ── Grant + secret/tag changes: build EnviDocument and reconcile ──────────
    let mut effective = new.clone();
    let current_doc: VaultDocument = hydrate(doc).map_err(|e| Error::Other(e.to_string()))?;
    let mut consumed_invites: Vec<String> = Vec::new();

    for id in &new.pending_grants {
        if let Some(m) = effective.members.iter_mut().find(|m| m.id == *id) {
            let pub_key_bytes = B64
                .decode(&m.public_key)
                .map_err(|_| Error::DecryptionFailed)?;
            let pub_key: [u8; 32] = pub_key_bytes
                .try_into()
                .map_err(|_| Error::DecryptionFailed)?;

            // Verify the invite MAC against the record stored in the document,
            // not the in-memory copy, so the check covers what's actually stored.
            let stored = current_doc
                .members
                .get(&m.id)
                .ok_or_else(|| Error::Other(format!("member not found: {}", m.id)))?;
            verify_pending_member(&current_doc, &session.dek, &session.private_key, stored)?;
            if !stored.invite_nonce.is_empty() {
                consumed_invites.push(stored.invite_nonce.clone());
            }

            m.wrapped_dek = wrap_dek(&session.dek, &pub_key)?;
            m.key_mac = compute_key_mac(&session.dek, &m.id, &m.public_key, &m.signing_key);
        }
    }
    effective.pending_grants.clear();

    let envi = state_to_envi_doc(doc, &effective, &old, &session.dek)?;
    reconcile(doc, &envi).map_err(|e| Error::Other(e.to_string()))?;
    for nonce in &consumed_invites {
        consume_invite(doc, nonce)?;
    }

    Ok(derive_state(doc, session, &effective))
}

/// Build an EnviDocument from State by encrypting all plaintext secrets.
/// Starts from the current doc (preserves doc_version, document_signature, etc.)
/// then overwrites secrets and members but only those that changed.
pub fn state_to_envi_doc(
    doc: &AutoCommit,
    new_state: &State,
    old_state: &State,
    dek: &[u8; 32],
) -> Result<VaultDocument> {
    let mut vault_doc: VaultDocument = hydrate(doc).map_err(|e| Error::Other(e.to_string()))?;

    // Index old plaintext secrets for O(1) lookup
    let old_map: HashMap<&str, &Secret> = old_state
        .secrets
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();

    // Remove deleted secrets
    let new_ids: HashSet<&str> = new_state.secrets.iter().map(|s| s.id.as_str()).collect();
    vault_doc
        .secrets
        .retain(|id, _| new_ids.contains(id.as_str()));

    for secret in &new_state.secrets {
        let tags_json = serde_json::to_string(&secret.tags)?;

        match old_map.get(secret.id.as_str()) {
            Some(old) => {
                // Secret existed before — only re-encrypt changed fields
                let enc = vault_doc.secrets.entry(secret.id.clone()).or_default();
                if old.name != secret.name {
                    enc.name = encrypt_field(&secret.name, dek)?;
                }
                if old.value != secret.value {
                    enc.value = encrypt_field(&secret.value, dek)?;
                }
                if old.description != secret.description {
                    enc.description = encrypt_field(&secret.description, dek)?;
                }
                let old_tags_json = serde_json::to_string(&old.tags)?;
                if old_tags_json != tags_json {
                    enc.tags = encrypt_field(&tags_json, dek)?;
                }
            }
            None => {
                // New secret — encrypt all fields
                vault_doc.secrets.insert(
                    secret.id.clone(),
                    lib::vault_document::Secret {
                        id: secret.id.clone(),
                        name: encrypt_field(&secret.name, dek)?,
                        value: encrypt_field(&secret.value, dek)?,
                        description: encrypt_field(&secret.description, dek)?,
                        tags: encrypt_field(&tags_json, dek)?,
                    },
                );
            }
        }
    }

    // Members: same pattern — preserve unchanged encrypted fields
    let old_member_map: HashMap<&str, &super::state::Member> = old_state
        .members
        .iter()
        .map(|member| (member.id.as_str(), member))
        .collect();

    let new_member_ids: HashSet<&str> = new_state
        .members
        .iter()
        .map(|member| member.id.as_str())
        .collect();

    vault_doc
        .members
        .retain(|id, _| new_member_ids.contains(id.as_str()));

    for member in &new_state.members {
        if old_member_map.contains_key(member.id.as_str()) {
            // Only overwrite fields that are explicitly being changed
            let enc = vault_doc.members.entry(member.id.clone()).or_default();
            enc.wrapped_dek = member.wrapped_dek.clone();
            enc.key_mac = member.key_mac.clone();
        } else {
            vault_doc.members.insert(
                member.id.clone(),
                lib::vault_document::Member {
                    id: member.id.clone(),
                    email: member.email.clone(),
                    public_key: member.public_key.clone(),
                    wrapped_dek: member.wrapped_dek.clone(),
                    signing_key: member.signing_key.clone(),
                    key_mac: member.key_mac.clone(),
                    invite_mac: member.invite_mac.clone(),
                    invite_nonce: member.invite_nonce.clone(),
                },
            );
        }
    }

    Ok(vault_doc)
}

/// Re-derive the in-memory State from the automerge document.
/// Copies footer from `current` so hints and status are preserved.
/// Always resets rotate_dek and pending_grants.
pub fn derive_state(doc: &AutoCommit, session: &Session, current: &State) -> State {
    let vault_doc: VaultDocument = hydrate(doc).unwrap_or_default();

    let mut secrets: Vec<Secret> = list_secrets(doc, &session.dek)
        .unwrap_or_default()
        .into_iter()
        .map(|s| Secret {
            id: s.id,
            name: s.name,
            value: s.value,
            description: s.description,
            tags: s.tags,
        })
        .collect();
    secrets.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));

    let mut members: Vec<Member> = vault_doc
        .members
        .values()
        .map(|m| Member {
            id: m.id.clone(),
            email: m.email.clone(),
            public_key: m.public_key.clone(),
            wrapped_dek: m.wrapped_dek.clone(),
            signing_key: m.signing_key.clone(),
            key_mac: m.key_mac.clone(),
            invite_mac: m.invite_mac.clone(),
            invite_nonce: m.invite_nonce.clone(),
            is_me: m.id == session.member_id,
        })
        .collect();
    members.sort_by(|a, b| a.email.cmp(&b.email));

    State {
        device_name: current.device_name.clone(),
        vault_id: current.vault_id.clone(),
        vault_name: current.vault_name.clone(),
        storage_config: current.storage_config.clone(),
        footer: current.footer.clone(),
        secrets,
        members,
        pending_grants: vec![],
        rotate_dek: false,
        new_invite: None,
        private_key: current.private_key,
        selected_tags: current.selected_tags.clone(),
        offline: current.offline,
    }
}
