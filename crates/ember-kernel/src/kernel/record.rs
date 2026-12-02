//! The parked form of an aproc: the state its log defines, as bytes (ADR-0003 D1 and D6).
//!
//! ```text
//! record  = ver: u8 | apid | tenant: u32 | parent: apid? | class | state | held
//!         | aseq: u64 | head_sseq: u64 | mailbox_upto: u64 | budget: u64 | spent: u64
//!         | failed: u16 | turns: u64 | children: u32
//!         | mailbox: [aseq: u64 | msg_id: hash16 | tokens: u32]
//!         | effects: [key: hash16 | class | sends: u16 | in_doubt: bool | tool: text | args: bytes]
//!         | timers:  [timer: u64 | at: u64]
//! ```
//!
//! Lists have a `u16` count. An aproc with an empty mailbox, no open effect and no timer
//! takes 81 bytes, or 93 with a parent.
//!
//! This is a projection of the log and not a part of it. It is not frozen: until
//! checkpoints exist, no record outlives the process that wrote it.

use std::collections::{BTreeMap, VecDeque};

use ember_types::codec::{Reader, Writer};
use ember_types::{
    Apid, AprocState, DecodeError, EffectClass, EncodeError, Hash16, HeldReason, SchedClass, Text,
    Wire,
};

use super::{Aproc, OpenEffect, Pending, Slice};

const RECORD_V1: u8 = 1;

fn count(field: &'static str, len: usize) -> Result<u16, EncodeError> {
    u16::try_from(len).map_err(|_| EncodeError::TooLong(field))
}

impl Aproc {
    /// The aproc as a parked record.
    ///
    /// # Errors
    /// A list is too long for its count. The aproc then stays in memory.
    pub(crate) fn to_record(&self) -> Result<Vec<u8>, EncodeError> {
        debug_assert!(self.slice == Slice::Idle && self.open_attempt.is_none());
        let mut out = Writer::new();
        out.u8(RECORD_V1);
        self.apid.encode(&mut out)?;
        out.u32(self.tenant);
        self.parent.encode(&mut out)?;
        self.class.encode(&mut out)?;
        self.state.encode(&mut out)?;
        self.held.encode(&mut out)?;
        for value in
            [self.aseq, self.head_sseq, self.mailbox_upto, self.budget_tokens, self.spent_tokens]
        {
            out.u64(value);
        }
        out.u16(self.failed_in_a_row);
        out.u64(self.turns);
        out.u32(self.children);
        out.u16(count("mailbox", self.mailbox.len())?);
        for pending in &self.mailbox {
            out.u64(pending.aseq);
            out.raw(&pending.msg_id);
            out.u32(pending.tokens);
        }
        out.u16(count("effects", self.effects.len())?);
        for (key, effect) in &self.effects {
            out.raw(key);
            effect.class.encode(&mut out)?;
            out.u16(effect.sends);
            out.bool(effect.in_doubt);
            Text::new(&effect.tool).map_err(|_| EncodeError::TooLong("tool"))?.encode(&mut out)?;
            out.bytes("args", &effect.args)?;
        }
        out.u16(count("timers", self.timers.len())?);
        for (timer, at) in &self.timers {
            out.u64(*timer);
            out.u64(*at);
        }
        Ok(out.into_vec())
    }

    /// The aproc a parked record holds. `now` becomes the time it was last used.
    ///
    /// # Errors
    /// The bytes are not a record of this version.
    pub(crate) fn from_record(bytes: &[u8], now: u64) -> Result<Aproc, DecodeError> {
        let mut input = Reader::new(bytes);
        let version = input.u8()?;
        if version != RECORD_V1 {
            return Err(DecodeError::UnsupportedVersion { record: 0, version });
        }
        let apid = Apid::decode(&mut input)?;
        let tenant = input.u32()?;
        let parent = Option::<Apid>::decode(&mut input)?;
        let class = SchedClass::decode(&mut input)?;
        let state = AprocState::decode(&mut input)?;
        let held = HeldReason::decode(&mut input)?;
        let aseq = input.u64()?;
        let head_sseq = input.u64()?;
        let mailbox_upto = input.u64()?;
        let budget_tokens = input.u64()?;
        let spent_tokens = input.u64()?;
        let failed_in_a_row = input.u16()?;
        let turns = input.u64()?;
        let children = input.u32()?;
        let mut mailbox = VecDeque::new();
        for _ in 0..input.u16()? {
            let aseq = input.u64()?;
            let msg_id: Hash16 = input.array()?;
            mailbox.push_back(Pending { aseq, msg_id, tokens: input.u32()? });
        }
        let mut effects = BTreeMap::new();
        for _ in 0..input.u16()? {
            let key: Hash16 = input.array()?;
            let class = EffectClass::decode(&mut input)?;
            let sends = input.u16()?;
            let in_doubt = input.bool("in_doubt")?;
            let tool = Text::decode(&mut input)?.as_str().to_owned();
            let args = input.bytes()?.to_vec();
            effects.insert(key, OpenEffect { class, tool, args, sends, in_doubt });
        }
        let mut timers = BTreeMap::new();
        for _ in 0..input.u16()? {
            let timer = input.u64()?;
            timers.insert(timer, input.u64()?);
        }
        input.finish()?;
        Ok(Aproc {
            apid,
            tenant,
            parent,
            class,
            state,
            held,
            aseq,
            head_sseq,
            mailbox,
            mailbox_upto,
            budget_tokens,
            spent_tokens,
            failed_in_a_row,
            turns,
            children,
            open_attempt: None,
            effects,
            timers,
            slice: Slice::Idle,
            used: now,
        })
    }
}
