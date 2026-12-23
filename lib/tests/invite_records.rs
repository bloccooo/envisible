mod common;

use automerge::AutoCommit;
use autosurgeon::{hydrate, reconcile, Reconcile};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use lib::{
    crypto::{
        compute_invite_mac, derive_private_key, derive_signing_key, get_public_key,
    },
    error::Error,
    invite::{create_invite, parse_invite, VaultPayload},
    members::{
        consume_invite, record_invite, recorded_invite_key, remove_member, rotate_dek,
        verify_pending_member,
    },
    storage::{FsConfig, StorageConfig},
    vault_document::{Member, VaultDocument},
};
use std::collections::HashMap;

const INVITEE_ID: &str = "invitee-id";

fn storage() -> StorageConfig {
    StorageConfig::Fs(FsConfig { root: "/tmp/test".to_string() })
}

fn vault_payload() -> VaultPayload {
    VaultPayload { id: common::VAULT_ID.to_string(), name: "Test Vault".to_string() }
}

/// Mirror what `setup` does on the invitee side: register as a pending member
/// with an invite MAC computed from the token.
fn register_invitee(doc: &mut AutoCommit, token: &str) -> Member {
    let payload = parse_invite(token).unwrap();
    let invite_pub: [u8; 32] =
        B64.decode(payload.invite_pub.unwrap()).unwrap().try_into().unwrap();

    let priv_key = derive_private_key("invitee-pass", common::VAULT_ID, INVITEE_ID).unwrap();
    let public_key = B64.encode(get_public_key(&priv_key));
    let signing_key = B64.encode(derive_signing_key(&priv_key).verifying_key().to_bytes());
    let invite_mac =
        compute_invite_mac(&priv_key, &invite_pub, INVITEE_ID, &public_key, &signing_key)
            .unwrap();

    let member = Member {
        id: INVITEE_ID.to_string(),
        email: "invitee@example.com".to_string(),
        public_key,
        signing_key,
        key_mac: String::new(),
        wrapped_dek: String::new(),
        invite_mac,
        invite_nonce: payload.nonce.unwrap(),
    };
    let mut vault_doc: VaultDocument = hydrate(&*doc).unwrap();
    vault_doc.members.insert(member.id.clone(), member.clone());
    reconcile(doc, &vault_doc).unwrap();
    member
}

/// Some other active member's private key (not the inviter).
fn other_member_key() -> [u8; 32] {
    derive_private_key("other-pass", common::VAULT_ID, "other-member").unwrap()
}

/// Inviter creates an invite and records it; invitee registers.
fn invited_vault() -> (common::Vault, Member) {
    let mut v = common::setup();
    let invite = create_invite(&storage(), vault_payload(), &v.private_key, &v.member_id).unwrap();
    record_invite(&mut v.doc, &v.dek, &v.member_id, &invite.nonce, &invite.invite_priv).unwrap();
    let member = register_invitee(&mut v.doc, &invite.token);
    (v, member)
}

fn doc(v: &common::Vault) -> VaultDocument {
    hydrate(&v.doc).unwrap()
}

#[test]
fn any_member_can_verify_with_recorded_invite() {
    let (v, member) = invited_vault();
    assert!(verify_pending_member(&doc(&v), &v.dek, &other_member_key(), &member).is_ok());
    assert!(verify_pending_member(&doc(&v), &v.dek, &v.private_key, &member).is_ok());
}

#[test]
fn recorded_invite_survives_dek_rotation() {
    let (mut v, member) = invited_vault();
    let new_dek = rotate_dek(&mut v.doc, &v.dek).unwrap();
    assert!(verify_pending_member(&doc(&v), &new_dek, &other_member_key(), &member).is_ok());
}

#[test]
fn swapped_public_key_fails_with_recorded_invite() {
    let (v, mut member) = invited_vault();
    let attacker = derive_private_key("attacker", common::VAULT_ID, INVITEE_ID).unwrap();
    member.public_key = B64.encode(get_public_key(&attacker));
    let err = verify_pending_member(&doc(&v), &v.dek, &other_member_key(), &member).unwrap_err();
    assert!(matches!(err, Error::InvalidInviteMac(_)), "got {err:?}");
}

#[test]
fn without_record_only_inviter_can_verify() {
    // Legacy flow: invite created but never recorded in the vault.
    let mut v = common::setup();
    let invite = create_invite(&storage(), vault_payload(), &v.private_key, &v.member_id).unwrap();
    let member = register_invitee(&mut v.doc, &invite.token);

    assert!(verify_pending_member(&doc(&v), &v.dek, &v.private_key, &member).is_ok());
    let err = verify_pending_member(&doc(&v), &v.dek, &other_member_key(), &member).unwrap_err();
    assert!(matches!(err, Error::InviteRecordMissing(_)), "got {err:?}");
}

#[test]
fn record_moved_to_another_nonce_is_rejected() {
    let (mut v, member) = invited_vault();
    let other = create_invite(&storage(), vault_payload(), &v.private_key, &v.member_id).unwrap();
    record_invite(&mut v.doc, &v.dek, &v.member_id, &other.nonce, &other.invite_priv).unwrap();

    // Storage attacker copies the other invite's ciphertext onto the invitee's nonce.
    let mut vault_doc = doc(&v);
    let moved = vault_doc.invites[&other.nonce].invite_key.clone();
    vault_doc.invites.get_mut(&member.invite_nonce).unwrap().invite_key = moved;
    reconcile(&mut v.doc, &vault_doc).unwrap();

    assert!(recorded_invite_key(&doc(&v), &v.dek, &member.invite_nonce).is_err());
    assert!(verify_pending_member(&doc(&v), &v.dek, &other_member_key(), &member).is_err());
}

#[test]
fn record_with_wrong_dek_is_rejected() {
    let (v, member) = invited_vault();
    let wrong = lib::crypto::generate_dek();
    assert!(verify_pending_member(&doc(&v), &wrong, &other_member_key(), &member).is_err());
}

#[test]
fn consume_invite_removes_record() {
    let (mut v, member) = invited_vault();
    consume_invite(&mut v.doc, &member.invite_nonce).unwrap();
    assert!(doc(&v).invites.is_empty());
    // Consuming again is a no-op.
    consume_invite(&mut v.doc, &member.invite_nonce).unwrap();
}

#[test]
fn removing_pending_member_revokes_their_invite() {
    let (mut v, _member) = invited_vault();
    remove_member(&mut v.doc, &v.dek, INVITEE_ID).unwrap();
    assert!(doc(&v).invites.is_empty());
}

#[test]
fn record_invite_prunes_expired_records() {
    let mut v = common::setup();
    let old = create_invite(&storage(), vault_payload(), &v.private_key, &v.member_id).unwrap();
    record_invite(&mut v.doc, &v.dek, &v.member_id, &old.nonce, &old.invite_priv).unwrap();

    let mut vault_doc = doc(&v);
    vault_doc.invites.get_mut(&old.nonce).unwrap().created_at = 0;
    reconcile(&mut v.doc, &vault_doc).unwrap();

    let new = create_invite(&storage(), vault_payload(), &v.private_key, &v.member_id).unwrap();
    record_invite(&mut v.doc, &v.dek, &v.member_id, &new.nonce, &new.invite_priv).unwrap();

    let invites = doc(&v).invites;
    assert_eq!(invites.len(), 1);
    assert!(invites.contains_key(&new.nonce));
}

#[test]
fn old_document_without_invites_field_hydrates() {
    #[derive(Reconcile)]
    struct OldVaultDocument {
        id: String,
        name: String,
        doc_version: u64,
        members: HashMap<String, Member>,
        secrets: HashMap<String, lib::vault_document::Secret>,
        document_signature: String,
    }
    let mut doc = AutoCommit::new();
    reconcile(
        &mut doc,
        &OldVaultDocument {
            id: "v".into(),
            name: "n".into(),
            doc_version: 1,
            members: HashMap::new(),
            secrets: HashMap::new(),
            document_signature: String::new(),
        },
    )
    .unwrap();
    let vault_doc: VaultDocument = hydrate(&doc).unwrap();
    assert!(vault_doc.invites.is_empty());
}

// --- Restoring an existing membership (setup after remove-vault) ---

mod existing_membership {
    use super::*;
    use lib::members::{membership, verify_active_member_key, Membership};

    #[test]
    fn membership_reports_none_pending_active() {
        let (v, _member) = invited_vault();
        let d = doc(&v);
        assert_eq!(membership(&d, &v.member_id), Membership::Active);
        assert_eq!(membership(&d, INVITEE_ID), Membership::Pending);
        assert_eq!(membership(&d, "stranger"), Membership::None);
    }

    #[test]
    fn correct_passphrase_restores_active_member() {
        let v = common::setup();
        let key =
            derive_private_key(common::PASSPHRASE, common::VAULT_ID, common::MEMBER_ID).unwrap();
        assert!(verify_active_member_key(&doc(&v), common::MEMBER_ID, &key).is_ok());
    }

    #[test]
    fn restore_still_works_after_dek_rotation() {
        let mut v = common::setup();
        rotate_dek(&mut v.doc, &v.dek).unwrap();
        assert!(verify_active_member_key(&doc(&v), common::MEMBER_ID, &v.private_key).is_ok());
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let v = common::setup();
        let key = derive_private_key("wrong", common::VAULT_ID, common::MEMBER_ID).unwrap();
        assert!(verify_active_member_key(&doc(&v), common::MEMBER_ID, &key).is_err());
    }

    #[test]
    fn pending_or_unknown_member_cannot_restore() {
        let (v, _member) = invited_vault();
        let invitee_key =
            derive_private_key("invitee-pass", common::VAULT_ID, INVITEE_ID).unwrap();
        assert!(matches!(
            verify_active_member_key(&doc(&v), INVITEE_ID, &invitee_key),
            Err(Error::AccessPending)
        ));
        assert!(matches!(
            verify_active_member_key(&doc(&v), "stranger", &invitee_key),
            Err(Error::NotAMember)
        ));
    }

    #[test]
    fn tampered_key_mac_is_rejected() {
        let mut v = common::setup();
        let mut d = doc(&v);
        d.members.get_mut(common::MEMBER_ID).unwrap().key_mac = "bogus".into();
        reconcile(&mut v.doc, &d).unwrap();
        assert!(verify_active_member_key(&doc(&v), common::MEMBER_ID, &v.private_key).is_err());
    }
}
