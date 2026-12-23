use crate::error::{Error, Result};
use automerge::AutoCommit;
use autosurgeon::{hydrate, Hydrate, Reconcile};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Automerge document — the entire vault.
/// Collections are maps keyed by UUID for stable CRDT keys.
/// Secret fields (name, value, description, tags) are AES-256-GCM encrypted
/// using the vault DEK. The DEK itself is X25519/ECIES-wrapped per member.
#[derive(Debug, Clone, Reconcile, Hydrate, Default)]
pub struct VaultDocument {
    pub id: String,
    pub name: String,
    pub doc_version: u64,
    pub members: HashMap<String, Member>,
    pub secrets: HashMap<String, Secret>,
    /// Ed25519 signature over the canonical document bytes (excluding this field).
    /// Format: "member_id:base64(signature)". Empty on unsigned documents.
    pub document_signature: String,
    /// Unix timestamp (seconds) of the last compaction, or None/absent on old docs.
    /// Peers treat None as 0. `missing` tells autosurgeon to return None when this
    /// key is absent from old documents, preserving backwards compatibility.
    #[autosurgeon(missing = "Default::default")]
    pub compaction_date: Option<u64>,
    /// Open invites keyed by invite nonce (base64). Each holds the invite private
    /// key encrypted under the DEK, so any active member can verify a pending
    /// member's invite MAC, not only the member who created the invite.
    /// Absent on old documents. Not part of the signed canonical bytes: entries
    /// are AEAD-encrypted and bound to their nonce, so they can't be forged or
    /// swapped without the DEK.
    #[autosurgeon(missing = "Default::default")]
    pub invites: HashMap<String, Invite>,
}

impl TryFrom<&AutoCommit> for VaultDocument {
    type Error = Error;

    fn try_from(document: &AutoCommit) -> Result<Self> {
        hydrate(document).map_err(|e| Error::Other(e.to_string()))
    }
}

#[derive(Debug, Clone, Reconcile, Hydrate, Default)]
pub struct Member {
    pub id: String,
    pub email: String,
    /// Base64-encoded X25519 public key
    pub public_key: String,
    /// ECIES-wrapped DEK; empty string = pending access
    pub wrapped_dek: String,
    /// Base64-encoded Ed25519 verifying key; empty string = old client / pending
    pub signing_key: String,
    /// HMAC-SHA256(DEK, member_id || ":" || public_key || ":" || signing_key).
    /// Allows any DEK-holder to verify public keys haven't been tampered with.
    /// Empty string = pending (set by granter when wrapping the DEK).
    pub key_mac: String,
    /// HMAC proving the invitee's public key was not swapped in storage.
    /// Computed via ECDH(invitee_priv, invite_pub) shared secret.
    /// Empty = old invite flow or genesis member.
    pub invite_mac: String,
    /// The nonce from the invite token, stored here so the inviter can
    /// re-derive the invite private key on demand without local storage.
    /// Empty = old invite flow or genesis member.
    pub invite_nonce: String,
}

#[derive(Debug, Clone, Reconcile, Hydrate, Default)]
pub struct Invite {
    /// Base64 invite nonce, same as the map key and the invitee's `invite_nonce`.
    pub nonce: String,
    /// Member ID of the inviter.
    pub inviter_id: String,
    /// encrypt_field("<nonce>:<base64(invite_priv)>", DEK). The nonce prefix binds
    /// the key to this entry so ciphertexts can't be moved between invites.
    pub invite_key: String,
    /// Unix timestamp (seconds) when the invite was created.
    pub created_at: u64,
}

#[derive(Debug, Clone, Reconcile, Hydrate, Default)]
pub struct Secret {
    pub id: String,
    /// base64(nonce[12] || ciphertext) — AES-256-GCM encrypted
    pub name: String,
    pub value: String,
    pub description: String,
    /// Encrypted JSON array of tag strings
    pub tags: String,
}

/// In-memory plaintext view of a secret (after decryption)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaintextSecret {
    pub id: String,
    pub name: String,
    pub value: String,
    pub description: String,
    pub tags: Vec<String>,
}
