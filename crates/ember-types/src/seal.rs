//! Sealing record payloads (ADR-0004 D7).
//!
//! - **Cipher:** AES-256-GCM-SIV. It is misuse-resistant: a repeated nonce leaks only that
//!   two plaintexts are equal.
//! - **Nonce:** deterministic, `BLAKE3(key_id ‖ shard ‖ owner_epoch ‖ boot ‖ sseq ‖ part)`
//!   cut to 12 bytes. No randomness is drawn on the cell, so a simulated run replays.
//! - **Associated data:** `(tenant, shard, sseq, owner_epoch, type, ver)`, so a sealed
//!   payload opens only at the position it was written for.
//!
//! A sealed payload is the ciphertext followed by the 16-byte tag.

use aes_gcm_siv::aead::{AeadInPlace, KeyInit};
use aes_gcm_siv::{Aes256GcmSiv, Key, Nonce, Tag};

use crate::codec::DecodeError;

/// The size of a key.
pub const KEY_BYTES: usize = 32;
/// The bytes a seal adds to a payload.
pub const SEAL_TAG_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;

/// Everything a seal is bound to. Two payloads sealed with the same key and the same
/// context use the same nonce, so a context must name one payload only: `boot` exists so
/// that an `sseq` reused after a restart still gets a fresh nonce.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SealContext {
    /// The key generation, from the shard header.
    pub key_id: u32,
    /// The `shard` field of the `EngineBatch`.
    pub shard: u32,
    /// The owner epoch of the `EngineBatch`.
    pub owner_epoch: u64,
    /// The owner's boot counter: persisted, and incremented on every start.
    pub boot: u64,
    /// The record's tenant.
    pub tenant: u32,
    /// The record's position in its shard.
    pub sseq: u64,
    /// The part of a multi-part body, or 0 for a record's own payload.
    pub part: u32,
    /// The record's type field, as written.
    pub type_field: u16,
    /// The record's payload version.
    pub ver: u8,
}

impl SealContext {
    fn nonce(&self) -> [u8; NONCE_BYTES] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.key_id.to_le_bytes());
        hasher.update(&self.shard.to_le_bytes());
        hasher.update(&self.owner_epoch.to_le_bytes());
        hasher.update(&self.boot.to_le_bytes());
        hasher.update(&self.sseq.to_le_bytes());
        hasher.update(&self.part.to_le_bytes());
        let hash = hasher.finalize();
        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(&hash.as_bytes()[..NONCE_BYTES]);
        nonce
    }

    fn associated_data(&self) -> [u8; 27] {
        let mut aad = [0u8; 27];
        aad[0..4].copy_from_slice(&self.tenant.to_le_bytes());
        aad[4..8].copy_from_slice(&self.shard.to_le_bytes());
        aad[8..16].copy_from_slice(&self.sseq.to_le_bytes());
        aad[16..24].copy_from_slice(&self.owner_epoch.to_le_bytes());
        aad[24..26].copy_from_slice(&self.type_field.to_le_bytes());
        aad[26] = self.ver;
        aad
    }
}

/// The data key of one tenant under one key generation.
///
/// The shard header names a key generation, and a batch can hold records of several
/// tenants, so each tenant's key is derived from the generation's key and the tenant id.
/// One tenant's key opens nothing of another tenant.
#[must_use]
pub fn tenant_key(generation_key: &[u8; KEY_BYTES], tenant: u32) -> [u8; KEY_BYTES] {
    let mut material = [0u8; KEY_BYTES + 4];
    material[..KEY_BYTES].copy_from_slice(generation_key);
    material[KEY_BYTES..].copy_from_slice(&tenant.to_le_bytes());
    blake3::derive_key("ember log v1 tenant data key", &material)
}

/// Seals `plaintext` for the position `context` names. The result is the ciphertext and
/// the tag: [`SEAL_TAG_BYTES`] longer than the plaintext.
#[must_use]
pub fn seal(key: &[u8; KEY_BYTES], context: &SealContext, plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key));
    let mut sealed = Vec::with_capacity(plaintext.len() + SEAL_TAG_BYTES);
    sealed.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&context.nonce()),
            &context.associated_data(),
            &mut sealed,
        )
        .expect("a payload shorter than 2^36 bytes always seals");
    sealed.extend_from_slice(&tag);
    sealed
}

/// Opens a payload sealed for the position `context` names.
///
/// # Errors
/// [`DecodeError::SealBroken`] when the key or the context differ from the ones used to
/// seal, or when a byte changed.
pub fn open(
    key: &[u8; KEY_BYTES],
    context: &SealContext,
    sealed: &[u8],
) -> Result<Vec<u8>, DecodeError> {
    let Some(body_len) = sealed.len().checked_sub(SEAL_TAG_BYTES) else {
        return Err(DecodeError::SealBroken);
    };
    let (body, tag) = sealed.split_at(body_len);
    let cipher = Aes256GcmSiv::new(Key::<Aes256GcmSiv>::from_slice(key));
    let mut plaintext = body.to_vec();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&context.nonce()),
            &context.associated_data(),
            &mut plaintext,
            Tag::from_slice(tag),
        )
        .map_err(|_| DecodeError::SealBroken)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_BYTES] = [7; KEY_BYTES];

    fn context() -> SealContext {
        SealContext {
            key_id: 1,
            shard: 0x0001_0002,
            owner_epoch: 3,
            boot: 4,
            tenant: 5,
            sseq: 6,
            part: 0,
            type_field: 5,
            ver: 1,
        }
    }

    #[test]
    fn a_sealed_payload_opens_at_its_own_position_only() {
        let sealed = seal(&KEY, &context(), b"the turn's output");
        assert_eq!(sealed.len(), b"the turn's output".len() + SEAL_TAG_BYTES);
        assert_eq!(open(&KEY, &context(), &sealed).as_deref(), Ok(&b"the turn's output"[..]));

        // Every field of the context is bound: change any one and the payload stays shut.
        let moved: [SealContext; 9] = [
            SealContext { key_id: 2, ..context() },
            SealContext { shard: 0x0001_0003, ..context() },
            SealContext { owner_epoch: 4, ..context() },
            SealContext { boot: 5, ..context() },
            SealContext { tenant: 6, ..context() },
            SealContext { sseq: 7, ..context() },
            SealContext { part: 1, ..context() },
            SealContext { type_field: 6, ..context() },
            SealContext { ver: 2, ..context() },
        ];
        for other in moved {
            assert_eq!(open(&KEY, &other, &sealed), Err(DecodeError::SealBroken), "{other:?}");
        }
    }

    #[test]
    fn a_changed_byte_or_a_wrong_key_does_not_open() {
        let sealed = seal(&KEY, &context(), b"body");
        for index in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[index] ^= 1;
            assert_eq!(open(&KEY, &context(), &changed), Err(DecodeError::SealBroken));
        }
        assert_eq!(open(&[8; KEY_BYTES], &context(), &sealed), Err(DecodeError::SealBroken));
        assert_eq!(
            open(&KEY, &context(), &sealed[..SEAL_TAG_BYTES - 1]),
            Err(DecodeError::SealBroken)
        );
    }

    #[test]
    fn sealing_is_deterministic_and_a_new_boot_changes_the_ciphertext() {
        let first = seal(&KEY, &context(), b"same");
        assert_eq!(first, seal(&KEY, &context(), b"same"));
        let after_restart = SealContext { boot: 5, ..context() };
        assert_ne!(first, seal(&KEY, &after_restart, b"same"));
        assert_ne!(first[..4], *b"same");
    }

    #[test]
    fn tenants_get_different_keys() {
        let a = tenant_key(&KEY, 1);
        let b = tenant_key(&KEY, 2);
        assert_ne!(a, b);
        assert_ne!(a, KEY);
        assert_eq!(a, tenant_key(&KEY, 1));
        let sealed = seal(&a, &context(), b"tenant one");
        assert_eq!(open(&b, &context(), &sealed), Err(DecodeError::SealBroken));
    }

    #[test]
    fn an_empty_payload_seals_to_a_tag() {
        let sealed = seal(&KEY, &context(), b"");
        assert_eq!(sealed.len(), SEAL_TAG_BYTES);
        assert_eq!(open(&KEY, &context(), &sealed), Ok(Vec::new()));
    }
}
