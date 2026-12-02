//! The hashes that name things in the log (`docs/interfaces-m0.md` §11).
//!
//! Every one is the first 16 bytes of a BLAKE3 hash with its own derivation context, so a
//! hash made for one purpose never equals one made for another.

use crate::apid::Apid;
use crate::wire::Hash16;

fn hash16(context: &str, parts: &[&[u8]]) -> Hash16 {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        // The length goes in first, so two splits of the same bytes hash differently.
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    let mut out = [0; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    out
}

/// The hash of a request's idempotency key, as `Create.key` and `Msg.msg_id` store it.
#[must_use]
pub fn idempotency_hash(key: &[u8]) -> Hash16 {
    hash16("ember idempotency key v1", &[key])
}

/// The hash of a request's body: the same key with another body is refused.
#[must_use]
pub fn body_hash(body: &[u8]) -> Hash16 {
    hash16("ember body hash v1", &[body])
}

/// The hash of a tool and its arguments: `H(tool, canonical args)` of ADR-0008 D4.
#[must_use]
pub fn args_hash(tool: &str, args: &[u8]) -> Hash16 {
    hash16("ember args hash v1", &[tool.as_bytes(), args])
}

/// The create key of a spawned child: its apid (ADR-0005 D3).
#[must_use]
pub fn child_create_key(child: Apid) -> Hash16 {
    hash16("ember child create key v1", &[&child.to_bytes()])
}

/// The id of the message that tells a parent its child exited.
#[must_use]
pub fn child_exit_msg_id(child: Apid) -> Hash16 {
    hash16("ember child exit message v1", &[&child.to_bytes()])
}

/// The id of the message a timer's firing appends: the timer's id, in the low 8 bytes.
#[must_use]
pub fn timer_msg_id(timer: u64) -> Hash16 {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&timer.to_le_bytes());
    out
}

/// An effect's idempotency key (ADR-0008 D4):
///
/// ```text
/// BLAKE3 derive_key("ember effect key v1",
///     apid(12) ‖ owner_epoch(3) ‖ turn_sseq(8) ‖ call_index(2) ‖ args_hash(16))[..16]
/// ```
///
/// The apid is in its binary form. The integers are little-endian, and the epoch is its low
/// three bytes. It is computed once, when the intent is written, and never again.
#[must_use]
pub fn effect_key(
    apid: Apid,
    owner_epoch: u32,
    turn_sseq: u64,
    call: u16,
    args: &Hash16,
) -> Hash16 {
    let mut input = [0u8; 12 + 3 + 8 + 2 + 16];
    input[..12].copy_from_slice(&apid.to_bytes());
    input[12..15].copy_from_slice(&owner_epoch.to_le_bytes()[..3]);
    input[15..23].copy_from_slice(&turn_sseq.to_le_bytes());
    input[23..25].copy_from_slice(&call.to_le_bytes());
    input[25..].copy_from_slice(args);
    let hash = blake3::derive_key("ember effect key v1", &input);
    let mut out = [0; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_purpose_has_its_own_hash() {
        let apid = Apid::new(1, 2, 3, 4).expect("in range");
        let all = [
            idempotency_hash(b"k"),
            body_hash(b"k"),
            args_hash("k", b""),
            args_hash("", b"k"),
            child_create_key(apid),
            child_exit_msg_id(apid),
            timer_msg_id(7),
            effect_key(apid, 1, 2, 0, &[0; 16]),
            effect_key(apid, 1, 2, 1, &[0; 16]),
            effect_key(apid, 2, 2, 0, &[0; 16]),
            effect_key(apid, 1, 3, 0, &[0; 16]),
        ];
        let distinct: std::collections::BTreeSet<Hash16> = all.iter().copied().collect();
        assert_eq!(distinct.len(), all.len());
    }

    #[test]
    fn the_effect_key_is_pinned() {
        // A change to the derivation would give old intents new keys. This value is frozen.
        let apid = Apid::new(1, 2, 3, 4).expect("in range");
        let key = effect_key(apid, 0x01_0203, 0x0A0B, 7, &[0x11; 16]);
        assert_eq!(
            key,
            effect_key(apid, 0xFF01_0203, 0x0A0B, 7, &[0x11; 16]),
            "only 3 bytes of the epoch"
        );
        let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "569d5fcff9a60a311e765512af7bb5aa");
    }
}
