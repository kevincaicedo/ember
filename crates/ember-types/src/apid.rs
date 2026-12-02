//! The aproc identifier (ADR-0005 D1).
//!
//! ```text
//! apid  = { group: u16, slot: u16 (0..16383), local: u64 }   // 12 bytes
//! local = owner_epoch: u24 | counter: u40
//! text  = "ap_" + Crockford base32 of the 12 bytes            // 23 characters
//! ```
//!
//! The identifier carries its own placement: `group` and `slot` say which shard owns the
//! aproc, so routing needs no directory lookup. `owner_epoch` makes a counter value that was
//! lost with an owner impossible to issue again.

use core::fmt;
use core::str::FromStr;

/// Slots in one placement group.
pub const SLOTS_PER_GROUP: u16 = 16_384;
/// The largest owner epoch an apid can carry (24 bits).
pub const OWNER_EPOCH_MAX: u32 = (1 << 24) - 1;
/// The largest per-slot counter an apid can carry (40 bits).
pub const COUNTER_MAX: u64 = (1 << 40) - 1;
/// The size of the binary form.
pub const APID_BYTES: usize = 12;
/// The length of the text form: `ap_` and 20 base32 characters.
pub const APID_TEXT_LEN: usize = 23;

const PREFIX: &str = "ap_";
const DIGITS: usize = APID_TEXT_LEN - PREFIX.len();
/// Crockford's alphabet in lower case: no `i`, `l`, `o` or `u`.
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The identifier of one aproc.
///
/// Ordering is by group, then slot, then `local`, which is also the order of the binary and
/// the text forms.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Apid {
    group: u16,
    slot: u16,
    local: u64,
}

/// Why a value is not an apid.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum ApidError {
    /// The slot is not below [`SLOTS_PER_GROUP`].
    SlotOutOfRange,
    /// The owner epoch is above [`OWNER_EPOCH_MAX`].
    EpochOutOfRange,
    /// The counter is above [`COUNTER_MAX`].
    CounterOutOfRange,
    /// The text does not start with `ap_`.
    MissingPrefix,
    /// The text is not [`APID_TEXT_LEN`] characters long.
    WrongLength,
    /// The text holds a character outside Crockford's base32 alphabet.
    InvalidCharacter,
    /// The text encodes more than 96 bits.
    Overflow,
}

impl fmt::Display for ApidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            ApidError::SlotOutOfRange => "the slot is not below 16384",
            ApidError::EpochOutOfRange => "the owner epoch does not fit 24 bits",
            ApidError::CounterOutOfRange => "the counter does not fit 40 bits",
            ApidError::MissingPrefix => "an apid starts with `ap_`",
            ApidError::WrongLength => "an apid is 23 characters long",
            ApidError::InvalidCharacter => "an apid uses Crockford's base32 alphabet",
            ApidError::Overflow => "the text encodes more than 96 bits",
        };
        f.write_str(text)
    }
}

impl core::error::Error for ApidError {}

impl Apid {
    /// The apid of the `counter`-th aproc that the owner of `owner_epoch` created in `slot`
    /// of `group`.
    ///
    /// # Errors
    /// The slot, the epoch or the counter is out of range.
    pub const fn new(
        group: u16,
        slot: u16,
        owner_epoch: u32,
        counter: u64,
    ) -> Result<Apid, ApidError> {
        if slot >= SLOTS_PER_GROUP {
            return Err(ApidError::SlotOutOfRange);
        }
        if owner_epoch > OWNER_EPOCH_MAX {
            return Err(ApidError::EpochOutOfRange);
        }
        if counter > COUNTER_MAX {
            return Err(ApidError::CounterOutOfRange);
        }
        Ok(Apid { group, slot, local: ((owner_epoch as u64) << 40) | counter })
    }

    /// The placement group.
    #[must_use]
    pub const fn group(self) -> u16 {
        self.group
    }

    /// The slot inside the group, below [`SLOTS_PER_GROUP`].
    #[must_use]
    pub const fn slot(self) -> u16 {
        self.slot
    }

    /// The epoch and the counter as one number.
    #[must_use]
    pub const fn local(self) -> u64 {
        self.local
    }

    /// The epoch of the owner that created the aproc.
    #[must_use]
    pub const fn owner_epoch(self) -> u32 {
        (self.local >> 40) as u32
    }

    /// The per-slot counter.
    #[must_use]
    pub const fn counter(self) -> u64 {
        self.local & COUNTER_MAX
    }

    /// The binary form: group, slot and `local`, each big-endian.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; APID_BYTES] {
        let g = self.group.to_be_bytes();
        let s = self.slot.to_be_bytes();
        let l = self.local.to_be_bytes();
        [g[0], g[1], s[0], s[1], l[0], l[1], l[2], l[3], l[4], l[5], l[6], l[7]]
    }

    /// The apid with this binary form.
    ///
    /// # Errors
    /// The slot is out of range. Every `local` value is valid.
    pub const fn from_bytes(bytes: [u8; APID_BYTES]) -> Result<Apid, ApidError> {
        let group = u16::from_be_bytes([bytes[0], bytes[1]]);
        let slot = u16::from_be_bytes([bytes[2], bytes[3]]);
        let local = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        if slot >= SLOTS_PER_GROUP {
            return Err(ApidError::SlotOutOfRange);
        }
        Ok(Apid { group, slot, local })
    }

    /// The 96 bits as one number, most significant byte first.
    const fn to_u128(self) -> u128 {
        ((self.group as u128) << 80) | ((self.slot as u128) << 64) | self.local as u128
    }
}

impl fmt::Display for Apid {
    /// Writes the canonical text: `ap_` and 20 lower-case base32 characters. Twenty
    /// characters hold 100 bits, so the first one is always `0` or `1`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.to_u128();
        let mut text = [0u8; APID_TEXT_LEN];
        text[..PREFIX.len()].copy_from_slice(PREFIX.as_bytes());
        for (i, out) in text[PREFIX.len()..].iter_mut().enumerate() {
            let shift = 5 * (DIGITS - 1 - i);
            *out = ALPHABET[((value >> shift) & 31) as usize];
        }
        // The buffer holds ASCII only.
        f.write_str(core::str::from_utf8(&text).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for Apid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Apid({self})")
    }
}

/// The value of one base32 character. Either case is read, and so are Crockford's aliases:
/// `i` and `l` as `1`, `o` as `0`.
const fn digit(character: u8) -> Option<u8> {
    let lower = character.to_ascii_lowercase();
    match lower {
        b'0' | b'o' => Some(0),
        b'1' | b'i' | b'l' => Some(1),
        b'2'..=b'9' => Some(lower - b'0'),
        b'a'..=b'h' => Some(lower - b'a' + 10),
        b'j' | b'k' => Some(lower - b'j' + 18),
        b'm' | b'n' => Some(lower - b'm' + 20),
        b'p'..=b't' => Some(lower - b'p' + 22),
        b'v'..=b'z' => Some(lower - b'v' + 27),
        _ => None,
    }
}

impl FromStr for Apid {
    type Err = ApidError;

    fn from_str(text: &str) -> Result<Apid, ApidError> {
        let Some(digits) = text.strip_prefix(PREFIX) else {
            return Err(ApidError::MissingPrefix);
        };
        if digits.len() != DIGITS {
            return Err(ApidError::WrongLength);
        }
        let mut value: u128 = 0;
        for character in digits.bytes() {
            let Some(d) = digit(character) else {
                return Err(ApidError::InvalidCharacter);
            };
            value = (value << 5) | u128::from(d);
        }
        if value >> 96 != 0 {
            return Err(ApidError::Overflow);
        }
        let mut bytes = [0u8; APID_BYTES];
        bytes.copy_from_slice(&value.to_be_bytes()[4..]);
        Apid::from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn layout_matches_the_adr() {
        let apid = Apid::new(0x0102, 0x0304, 0x05_0607, 0x08_090a_0b0c).expect("in range");
        assert_eq!(apid.to_bytes(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(apid.group(), 0x0102);
        assert_eq!(apid.slot(), 0x0304);
        assert_eq!(apid.owner_epoch(), 0x05_0607);
        assert_eq!(apid.counter(), 0x08_090a_0b0c);
        assert_eq!(apid.to_string().len(), APID_TEXT_LEN);
    }

    #[test]
    fn the_smallest_and_the_largest_apid_have_fixed_text() {
        let smallest = Apid::new(0, 0, 0, 0).expect("in range");
        assert_eq!(smallest.to_string(), "ap_00000000000000000000");
        let largest = Apid::new(u16::MAX, SLOTS_PER_GROUP - 1, OWNER_EPOCH_MAX, COUNTER_MAX)
            .expect("in range");
        assert_eq!(largest.to_string(), "ap_1zzz7zzzzzzzzzzzzzzz");
    }

    #[test]
    fn out_of_range_parts_are_refused() {
        assert_eq!(Apid::new(0, SLOTS_PER_GROUP, 0, 0), Err(ApidError::SlotOutOfRange));
        assert_eq!(Apid::new(0, 0, OWNER_EPOCH_MAX + 1, 0), Err(ApidError::EpochOutOfRange));
        assert_eq!(Apid::new(0, 0, 0, COUNTER_MAX + 1), Err(ApidError::CounterOutOfRange));
        let mut bytes = [0u8; APID_BYTES];
        bytes[2] = 0x40; // slot 16384
        assert_eq!(Apid::from_bytes(bytes), Err(ApidError::SlotOutOfRange));
    }

    #[test]
    fn malformed_text_is_refused() {
        assert_eq!("00000000000000000000".parse::<Apid>(), Err(ApidError::MissingPrefix));
        assert_eq!("ap_0".parse::<Apid>(), Err(ApidError::WrongLength));
        assert_eq!("ap_0000000000000000000u".parse::<Apid>(), Err(ApidError::InvalidCharacter));
        // The first character may only be 0 or 1: anything larger is past 96 bits.
        assert_eq!("ap_20000000000000000000".parse::<Apid>(), Err(ApidError::Overflow));
        // 96 bits that name slot 16384.
        assert_eq!("ap_00008000000000000000".parse::<Apid>(), Err(ApidError::SlotOutOfRange));
    }

    #[test]
    fn upper_case_and_crockford_aliases_parse_to_the_same_apid() {
        let apid = Apid::new(7, 11, 3, 1_000_001).expect("in range");
        let text = apid.to_string();
        assert_eq!(text.to_uppercase().replace("AP_", "ap_").parse::<Apid>(), Ok(apid));
        let aliased = text.replace('0', "o").replace('1', "l");
        assert_eq!(aliased.parse::<Apid>(), Ok(apid));
    }

    prop_compose! {
        fn any_apid()(
            group in any::<u16>(),
            slot in 0..SLOTS_PER_GROUP,
            epoch in 0..=OWNER_EPOCH_MAX,
            counter in 0..=COUNTER_MAX,
        ) -> Apid {
            Apid::new(group, slot, epoch, counter).expect("in range")
        }
    }

    proptest! {
        #[test]
        fn bytes_round_trip(apid in any_apid()) {
            prop_assert_eq!(Apid::from_bytes(apid.to_bytes()), Ok(apid));
        }

        #[test]
        fn text_round_trips(apid in any_apid()) {
            let text = apid.to_string();
            prop_assert_eq!(text.len(), APID_TEXT_LEN);
            prop_assert_eq!(text.parse::<Apid>(), Ok(apid));
        }

        #[test]
        fn the_three_orders_agree(a in any_apid(), b in any_apid()) {
            prop_assert_eq!(a.cmp(&b), a.to_bytes().cmp(&b.to_bytes()));
            prop_assert_eq!(a.cmp(&b), a.to_string().cmp(&b.to_string()));
        }

        #[test]
        fn parsing_never_panics(text in "\\PC{0,40}") {
            let _ = text.parse::<Apid>();
        }
    }
}
