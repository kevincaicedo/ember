//! An independent reading of the log, for oracle O7.
//!
//! The kernel rebuilds its state from the log with its own `apply`. Comparing a kernel with
//! its own replay passes when both are wrong in the same way. This module is a second
//! implementation of what each record does to an aproc. It is written from section 7.5 of
//! `docs/interfaces-m0.md`, decodes with `ember-types` only, and shares no code with the
//! kernel's `apply`.
//!
//! It also checks the rules of the log that need no kernel to state: positions without a
//! gap, records that name something open, a cursor that never moves back.

use std::collections::BTreeMap;

use ember_kernel::devlog::RecoveredBatch;
use ember_kernel::kernel::Aproc;
use ember_types::{
    Apid, AprocState, BatchView, DecodeError, FailReason, Hash16, HeldReason, MsgSource, Payload,
    SchedClass, SealContext, Usage, open, tenant_key,
};

/// One record of the log, opened and decoded.
pub(crate) struct Record {
    /// The tenant in the record's header.
    pub(crate) tenant: u32,
    /// The record's position in its shard.
    pub(crate) sseq: u64,
    /// What it says.
    pub(crate) payload: Payload,
}

/// Opens and decodes every record of one batch. A type this build does not know is skipped,
/// as the format allows.
pub(crate) fn records(
    batch: &RecoveredBatch,
    generation_key: &[u8; 32],
) -> Result<Vec<Record>, DecodeError> {
    let view = BatchView::parse(&batch.bytes)?;
    let mut out = Vec::new();
    for record in view.records() {
        let Some(kind) = record.header.record_type() else { continue };
        let plain = if kind.is_sealed() {
            let context = SealContext {
                key_id: view.header().key_id,
                shard: batch.shard,
                owner_epoch: batch.owner_epoch,
                boot: batch.boot,
                tenant: record.header.tenant,
                sseq: record.header.sseq,
                part: 0,
                type_field: record.header.type_field,
                ver: record.header.ver,
            };
            open(&tenant_key(generation_key, record.header.tenant), &context, record.payload)?
        } else {
            record.payload.to_vec()
        };
        out.push(Record {
            tenant: record.header.tenant,
            sseq: record.header.sseq,
            payload: Payload::decode(kind, record.header.ver, &plain)?,
        });
    }
    Ok(out)
}

/// The part of an aproc's lifecycle that the log records. The rest (runnable, in a slice,
/// awaiting, parked) is never logged.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Life {
    Open,
    Held,
    Exited,
    Moving,
}

impl Life {
    fn of(state: AprocState) -> Life {
        match state {
            AprocState::Held => Life::Held,
            AprocState::Exited => Life::Exited,
            AprocState::Moving => Life::Moving,
            _ => Life::Open,
        }
    }
}

/// One aproc, as the log defines it.
#[derive(Debug)]
struct Walked {
    tenant: u32,
    parent: Option<Apid>,
    class: SchedClass,
    life: Life,
    held: HeldReason,
    aseq: u64,
    head_sseq: u64,
    /// The messages no turn has consumed: position, id, tokens.
    mailbox: Vec<(u64, Hash16, u32)>,
    mailbox_upto: u64,
    budget_tokens: u64,
    spent_tokens: u64,
    failed_in_a_row: u16,
    turns: u64,
    children: u32,
    /// The attempt with no outcome yet: its position and its reservation.
    open_attempt: Option<(u64, u64)>,
    /// Each open effect: the number of its last send, and whether it is in doubt.
    effects: BTreeMap<Hash16, (u16, bool)>,
    timers: BTreeMap<u64, u64>,
}

impl Walked {
    /// An attempt's outcome replaces its reservation with what was used.
    fn settle(&mut self, attempt_aseq: u64, usage: &Usage) -> Option<String> {
        let used = u64::from(usage.input)
            + u64::from(usage.output)
            + u64::from(usage.cache_read)
            + u64::from(usage.cache_write);
        self.spent_tokens = self.spent_tokens.saturating_add(used);
        match self.open_attempt.take() {
            Some((open, reserved)) => {
                let unused = reserved.saturating_sub(used);
                self.budget_tokens = self.budget_tokens.saturating_add(unused);
                (open != attempt_aseq).then(|| {
                    format!("an outcome names attempt {attempt_aseq}, and attempt {open} is open")
                })
            }
            None => Some(format!("an outcome names attempt {attempt_aseq}, and none is open")),
        }
    }
}

/// The state a log defines, and the rules of the log it broke.
#[derive(Debug, Default)]
pub(crate) struct Walk {
    aprocs: BTreeMap<Apid, Walked>,
    /// Each rule of the log that a record broke.
    pub(crate) broken: Vec<String>,
}

impl Walk {
    /// Reads the batches a recovery returned.
    pub(crate) fn of(
        batches: &[RecoveredBatch],
        generation_key: &[u8; 32],
    ) -> Result<Walk, DecodeError> {
        let mut walk = Walk::default();
        for batch in batches {
            for record in records(batch, generation_key)? {
                walk.step(&record);
            }
        }
        Ok(walk)
    }

    /// Applies one record.
    fn step(&mut self, record: &Record) {
        let Walk { aprocs, broken } = self;
        let Some(head) = record.payload.head() else { return };
        let (apid, aseq) = (head.apid, head.aseq);
        let kind = record.payload.record_type();
        if let Payload::Create(create) = &record.payload {
            if aseq != 1 {
                broken.push(format!("{apid}: `Create` is at position {aseq}, not 1"));
            }
            let walked = Walked {
                tenant: record.tenant,
                parent: create.parent,
                class: create.class,
                life: Life::Open,
                held: HeldReason::None,
                aseq,
                head_sseq: record.sseq,
                mailbox: Vec::new(),
                mailbox_upto: 0,
                budget_tokens: create.budget_tokens,
                spent_tokens: 0,
                failed_in_a_row: 0,
                turns: 0,
                children: 0,
                open_attempt: None,
                effects: BTreeMap::new(),
                timers: BTreeMap::new(),
            };
            if aprocs.insert(apid, walked).is_some() {
                broken.push(format!("{apid} was created twice"));
            }
            return;
        }
        let Some(aproc) = aprocs.get_mut(&apid) else {
            broken.push(format!("a {kind:?} record names {apid}, which no `Create` made"));
            return;
        };
        if aseq != aproc.aseq + 1 {
            broken.push(format!(
                "{apid}: {kind:?} is at position {aseq}, after position {}",
                aproc.aseq
            ));
        }
        aproc.aseq = aseq;
        aproc.head_sseq = record.sseq;
        match &record.payload {
            Payload::Msg(msg) => {
                aproc.mailbox.push((aseq, msg.msg_id, msg.tokens));
                if msg.source == MsgSource::Timer {
                    // The firing of a timer clears it. Its id is the low 8 bytes.
                    let mut low = [0; 8];
                    low.copy_from_slice(&msg.msg_id[..8]);
                    aproc.timers.remove(&u64::from_le_bytes(low));
                }
            }
            Payload::DeadLetter(dead) => aproc.mailbox.retain(|message| message.1 != dead.msg_id),
            Payload::Attempt(attempt) => {
                if let Some((open, _)) = aproc.open_attempt {
                    broken.push(format!(
                        "{apid}: attempt {aseq} starts while attempt {open} is open"
                    ));
                }
                let reserved =
                    u64::from(attempt.est_input_tokens) + u64::from(attempt.max_output_tokens);
                aproc.budget_tokens = aproc.budget_tokens.saturating_sub(reserved);
                aproc.open_attempt = Some((aseq, reserved));
            }
            Payload::AttemptFailed(failed) => {
                if let Some(rule) = aproc.settle(failed.attempt_aseq, &failed.usage) {
                    broken.push(format!("{apid}: {rule}"));
                }
                if failed.reason != FailReason::HedgeLost {
                    aproc.failed_in_a_row = aproc.failed_in_a_row.saturating_add(1);
                }
            }
            Payload::Turn(turn) => {
                if let Some(rule) = aproc.settle(turn.attempt_aseq, &turn.usage) {
                    broken.push(format!("{apid}: {rule}"));
                }
                aproc.failed_in_a_row = 0;
                aproc.turns += 1;
                if turn.mailbox_upto < aproc.mailbox_upto {
                    broken.push(format!(
                        "{apid}: turn {aseq} moves the cursor back, from {} to {}",
                        aproc.mailbox_upto, turn.mailbox_upto
                    ));
                }
                aproc.mailbox_upto = turn.mailbox_upto;
                aproc.mailbox.retain(|message| message.0 > turn.mailbox_upto);
                for op in &turn.timers {
                    if op.at == 0 {
                        aproc.timers.remove(&op.timer);
                    } else {
                        aproc.timers.insert(op.timer, op.at);
                    }
                }
            }
            Payload::Intent(intent) => {
                let already_open = aproc.effects.insert(intent.key, (1, false));
                if already_open.is_some() {
                    broken.push(format!("{apid}: an effect was opened twice"));
                }
            }
            Payload::EffectAttempt(again) => match aproc.effects.get_mut(&again.key) {
                Some(effect) => effect.0 = again.attempt,
                None => broken.push(format!("{apid}: `EffectAttempt` names no open effect")),
            },
            Payload::InDoubt(doubt) => match aproc.effects.get_mut(&doubt.key) {
                Some(effect) => effect.1 = true,
                None => broken.push(format!("{apid}: `InDoubt` names no open effect")),
            },
            Payload::Result(result) => {
                let closed = aproc.effects.remove(&result.key);
                if closed.is_none() {
                    broken.push(format!("{apid}: `Result` names no open effect"));
                }
            }
            Payload::Spawn(spawn) => {
                aproc.budget_tokens = aproc.budget_tokens.saturating_sub(spawn.budget_tokens);
                aproc.children += 1;
            }
            Payload::State(state) => {
                aproc.life = Life::of(state.to);
                aproc.held = state.reason;
                if aproc.life == Life::Exited {
                    aproc.timers.clear();
                }
            }
            _ => {}
        }
    }

    /// Each way a kernel's aprocs differ from what the log defines, up to `limit`.
    pub(crate) fn differences<'a>(
        &self,
        kernel: impl Iterator<Item = &'a Aproc>,
        limit: usize,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let mut held_by_kernel = 0;
        for aproc in kernel {
            held_by_kernel += 1;
            let apid = aproc.apid;
            let Some(log) = self.aprocs.get(&apid) else {
                out.push(format!("{apid} is in the kernel, and no `Create` is in the log"));
                continue;
            };
            let mailbox: Vec<(u64, Hash16, u32)> = aproc
                .mailbox
                .iter()
                .map(|message| (message.aseq, message.msg_id, message.tokens))
                .collect();
            let effects: BTreeMap<Hash16, (u16, bool)> =
                aproc.effects().map(|(key, sends, doubt)| (key, (sends, doubt))).collect();
            let timers: BTreeMap<u64, u64> = aproc.timer_entries().collect();
            let mut differ = |field: &str, kernel: String, log: String| {
                if kernel != log {
                    out.push(format!(
                        "{apid}: {field} is {kernel} in the kernel, and the log says {log}"
                    ));
                }
            };
            let show = |value: &dyn std::fmt::Debug| format!("{value:?}");
            differ("tenant", show(&aproc.tenant), show(&log.tenant));
            differ("parent", show(&aproc.parent), show(&log.parent));
            differ("class", show(&aproc.class), show(&log.class));
            differ("lifecycle", show(&Life::of(aproc.state)), show(&log.life));
            differ("held reason", show(&aproc.held), show(&log.held));
            differ("aseq", show(&aproc.aseq), show(&log.aseq));
            differ("head sseq", show(&aproc.head_sseq), show(&log.head_sseq));
            differ("mailbox", show(&mailbox), show(&log.mailbox));
            differ("mailbox cursor", show(&aproc.mailbox_upto), show(&log.mailbox_upto));
            differ("budget", show(&aproc.budget_tokens), show(&log.budget_tokens));
            differ("spent", show(&aproc.spent_tokens), show(&log.spent_tokens));
            differ("failed attempts", show(&aproc.failed_in_a_row), show(&log.failed_in_a_row));
            differ("turns", show(&aproc.turns), show(&log.turns));
            differ("children", show(&aproc.children), show(&log.children));
            differ("open attempt", show(&aproc.open_attempt()), show(&log.open_attempt));
            differ("open effects", show(&effects), show(&log.effects));
            differ("timers", show(&timers), show(&log.timers));
        }
        if held_by_kernel != self.aprocs.len() {
            out.push(format!(
                "the kernel holds {held_by_kernel} aprocs, and the log made {}",
                self.aprocs.len()
            ));
        }
        out.truncate(limit);
        out
    }
}
