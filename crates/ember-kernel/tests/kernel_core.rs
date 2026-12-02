//! The kernel core, driven by hand: every step is explicit, and "durable" is a call.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use ember_kernel::kernel::{
    Call, Completion, CreateRequest, Created, Incoming, Kernel, KernelConfig, LoggedBatch,
    ModelOutcome, Outbound, Posted, RecoverError, SealedBatch, ToolOutcome,
};
use ember_kernel::park::{ParkStore, Taken};
use ember_types::keys;
use ember_types::{
    Apid, AprocState, BatchView, EffectClass, FailReason, HeldReason, MsgSource, Payload,
    RecordType, ResultStatus, SchedClass, SealContext, Signal, StopReason, Text, Usage, open,
    tenant_key,
};
use inf_foundation::time::Nanos;

const TENANT: u32 = 7;

struct Rig {
    kernel: Kernel,
    log: Vec<SealedBatch>,
    now: u64,
    out: Vec<Outbound>,
}

impl Rig {
    fn new() -> Rig {
        Rig {
            kernel: Kernel::new(KernelConfig::dev(1)),
            log: Vec::new(),
            now: 1_000_000_000,
            out: Vec::new(),
        }
    }

    fn now(&self) -> Nanos {
        Nanos(self.now)
    }

    /// Seals what is staged, makes it durable, and collects what the kernel released.
    fn flush(&mut self) {
        self.now += 1_000_000;
        if let Some(batch) = self.kernel.seal(Nanos(self.now)) {
            let last = batch.sseq_last;
            self.log.push(batch);
            self.kernel.on_durable(last);
        }
        self.out.extend(self.kernel.take_outbound());
    }

    fn create(&mut self, key: &[u8], budget_tokens: u64) -> Apid {
        let request = CreateRequest {
            tenant: TENANT,
            key: keys::idempotency_hash(key),
            body_hash: keys::body_hash(b"create"),
            agent: Text::new("support").expect("short"),
            agent_version: 1,
            class: SchedClass::Int,
            budget_tokens,
        };
        let Created::New(apid) = self.kernel.create(self.now(), request) else {
            panic!("a new key makes a new aproc")
        };
        self.flush();
        apid
    }

    fn post(&mut self, apid: Apid, id: &[u8], body: &[u8]) -> Posted {
        let message = Incoming {
            msg_id: keys::idempotency_hash(id),
            source: MsgSource::Client,
            sender: None,
            tokens: 100,
            body: body.to_vec(),
        };
        self.kernel.post(self.now(), apid, message)
    }

    /// Starts slices and returns the model calls that were released.
    fn run(&mut self) -> Vec<(Apid, u64, u64)> {
        self.kernel.run(self.now(), 64);
        self.flush();
        self.take(|out| match out {
            Outbound::ModelCall { apid, attempt_aseq, boot, .. } => {
                Some((*apid, *attempt_aseq, *boot))
            }
            _ => None,
        })
    }

    fn answer(&mut self, call: (Apid, u64, u64), calls: Vec<Call>) {
        let completion = Completion {
            model: Text::new("fake-1").expect("short"),
            usage: Usage { input: 100, output: 50, cache_read: 0, cache_write: 0 },
            stop: if calls.is_empty() { StopReason::EndTurn } else { StopReason::ToolUse },
            output: b"ok".to_vec(),
            calls,
            duration_ms: 12,
        };
        self.kernel.model_done(
            self.now(),
            call.0,
            call.1,
            call.2,
            ModelOutcome::Completed(completion),
        );
        self.flush();
    }

    fn fail(&mut self, call: (Apid, u64, u64)) {
        let outcome =
            ModelOutcome::Failed { reason: FailReason::ProviderError, status: 503, usage: None };
        self.kernel.model_done(self.now(), call.0, call.1, call.2, outcome);
        self.flush();
    }

    /// Removes and returns the released items that `pick` selects.
    fn take<T>(&mut self, pick: impl Fn(&Outbound) -> Option<T>) -> Vec<T> {
        let picked = self.out.iter().filter_map(&pick).collect();
        self.out.retain(|out| pick(out).is_none());
        picked
    }

    fn sends(&mut self) -> Vec<(Apid, [u8; 16], u16)> {
        self.take(|out| match out {
            Outbound::ToolSend { apid, key, send, .. } => Some((*apid, *key, *send)),
            _ => None,
        })
    }

    fn logged(&self) -> impl Iterator<Item = LoggedBatch<'_>> {
        self.log.iter().map(|batch| LoggedBatch {
            shard: batch.shard,
            owner_epoch: batch.owner_epoch,
            boot: 1,
            bytes: &batch.bytes,
        })
    }

    fn recover(&self) -> Kernel {
        Kernel::recover(KernelConfig::dev(2), self.logged(), self.now()).expect("the log is whole")
    }

    /// Every record of the log, decoded from the bytes alone.
    fn records(&self) -> Vec<Payload> {
        let config = KernelConfig::dev(1);
        let mut records = Vec::new();
        for batch in &self.log {
            let view = BatchView::parse(&batch.bytes).expect("a valid batch");
            for record in view.records() {
                let kind = record.header.record_type().expect("known");
                let plain = if kind.is_sealed() {
                    let context = SealContext {
                        key_id: view.header().key_id,
                        shard: batch.shard,
                        owner_epoch: batch.owner_epoch,
                        boot: 1,
                        tenant: record.header.tenant,
                        sseq: record.header.sseq,
                        part: 0,
                        type_field: record.header.type_field,
                        ver: record.header.ver,
                    };
                    let key = tenant_key(&config.generation_key, record.header.tenant);
                    open(&key, &context, record.payload).expect("the seal holds")
                } else {
                    record.payload.to_vec()
                };
                records.push(Payload::decode(kind, record.header.ver, &plain).expect("decodes"));
            }
        }
        records
    }

    fn types(&self) -> Vec<RecordType> {
        self.records().iter().map(Payload::record_type).collect()
    }
}

fn tool(name: &str, class: EffectClass) -> Call {
    Call::Tool { tool: name.to_owned(), class, args: br#"{"q":1}"#.to_vec() }
}

fn ok(output: &[u8]) -> ToolOutcome {
    ToolOutcome { status: ResultStatus::Ok, code: 200, output: output.to_vec() }
}

#[test]
fn a_message_becomes_a_turn() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 10_000);
    assert_eq!(rig.take(|out| matches!(out, Outbound::Created { .. }).then_some(())).len(), 1);
    assert_eq!(rig.kernel.aproc(apid).expect("exists").state, AprocState::Created);

    assert_eq!(rig.post(apid, b"m1", b"hello"), Posted::Accepted { aseq: 2 });
    let calls = rig.run();
    assert_eq!(calls, [(apid, 3, 1)]);
    assert_eq!(
        rig.take(|out| matches!(out, Outbound::Accepted { aseq: 2, .. }).then_some(())).len(),
        1
    );
    // The reservation is charged before the call: 100 input and 1,024 output.
    assert_eq!(rig.kernel.aproc(apid).expect("exists").budget_tokens, 10_000 - 1_124);

    rig.answer(calls[0], vec![]);
    assert_eq!(
        rig.take(|out| matches!(out, Outbound::TurnCommitted { aseq: 4, .. }).then_some(())).len(),
        1
    );
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.turns, aproc.mailbox.len(), aproc.mailbox_upto), (1, 0, 2));
    // The turn settles the reservation to what the provider billed.
    assert_eq!((aproc.budget_tokens, aproc.spent_tokens), (10_000 - 150, 150));
    assert_eq!(aproc.state, AprocState::Awaiting);
    assert!(rig.kernel.settled());
    assert_eq!(
        rig.types(),
        [RecordType::Create, RecordType::Msg, RecordType::Attempt, RecordType::Turn]
    );
}

#[test]
fn nothing_leaves_before_its_record_is_durable() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 10_000);
    rig.out.clear();
    rig.post(apid, b"m1", b"hello");
    rig.kernel.run(rig.now(), 8);
    assert!(rig.kernel.take_outbound().is_empty(), "staged is not durable");
    let batch = rig.kernel.seal(rig.now()).expect("records are staged");
    assert!(rig.kernel.take_outbound().is_empty(), "sealed is not durable");
    rig.kernel.on_durable(batch.sseq_last - 1);
    assert!(rig.kernel.take_outbound().is_empty(), "a batch is durable as a whole");
    rig.kernel.on_durable(batch.sseq_last);
    let released = rig.kernel.take_outbound();
    assert!(matches!(released[0], Outbound::Accepted { .. }));
    assert!(matches!(released[1], Outbound::ModelCall { .. }));
    assert_eq!(released.len(), 2);
}

#[test]
fn a_repeated_request_is_answered_from_the_first() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 10_000);
    let again = |rig: &mut Rig, body: &[u8]| {
        let request = CreateRequest {
            tenant: TENANT,
            key: keys::idempotency_hash(b"k1"),
            body_hash: keys::body_hash(body),
            agent: Text::default(),
            agent_version: 1,
            class: SchedClass::Int,
            budget_tokens: 1,
        };
        rig.kernel.create(rig.now(), request)
    };
    assert_eq!(again(&mut rig, b"create"), Created::Existing(apid));
    assert_eq!(again(&mut rig, b"another body"), Created::Mismatch);

    assert_eq!(rig.post(apid, b"m1", b"hello"), Posted::Accepted { aseq: 2 });
    // The first copy is staged, not durable. A repeat must not be told "accepted" yet.
    assert_eq!(rig.post(apid, b"m1", b"hello"), Posted::Committing);
    rig.flush();
    assert_eq!(rig.post(apid, b"m1", b"hello"), Posted::Duplicate { aseq: 2 });
    assert_eq!(rig.post(apid, b"m1", b"other"), Posted::Mismatch);
    let stranger = Apid::new(0, 1, 1, 999).expect("in range");
    assert_eq!(rig.post(stranger, b"m1", b"hello"), Posted::Unknown);
    rig.flush();
    assert_eq!(rig.kernel.aproc(apid).expect("exists").mailbox.len(), 1);
    // The window is 24 hours of log time. After it, the id is new again.
    rig.now += 25 * 3_600 * 1_000_000_000;
    assert_eq!(rig.post(apid, b"m1", b"hello"), Posted::Accepted { aseq: 3 });
}

#[test]
fn a_tool_call_holds_the_next_slice_until_its_result() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 100_000);
    rig.post(apid, b"m1", b"hello");
    let calls = rig.run();
    rig.kernel.model_done(
        rig.now(),
        apid,
        calls[0].1,
        1,
        ModelOutcome::Completed(Completion {
            model: Text::default(),
            usage: Usage { input: 100, output: 50, cache_read: 0, cache_write: 0 },
            stop: StopReason::ToolUse,
            output: vec![b'o'; 9_000],
            calls: vec![
                tool("search", EffectClass::Pure),
                tool("crm.update", EffectClass::Idempotent),
            ],
            duration_ms: 5,
        }),
    );
    assert!(rig.kernel.take_outbound().is_empty(), "no send before the intent is durable");
    rig.flush();
    let sends = rig.sends();
    assert_eq!(sends.len(), 2);
    assert_ne!(sends[0].1, sends[1].1, "each call has its own key");

    // A new message arrives. The start rule keeps the aproc waiting for both results.
    rig.post(apid, b"m2", b"more");
    assert!(rig.run().is_empty());
    rig.kernel.tool_done(rig.now(), apid, sends[0].1, ok(b"found"));
    assert!(rig.run().is_empty());
    rig.kernel.tool_done(rig.now(), apid, sends[1].1, ok(b"updated"));
    // A result for a key that is closed, or was never open, is dropped at the gate.
    rig.kernel.tool_done(rig.now(), apid, sends[1].1, ok(b"again"));
    rig.kernel.tool_done(rig.now(), apid, [9; 16], ok(b"stray"));
    assert_eq!(rig.kernel.stats().gate_drops, 2);
    let calls = rig.run();
    assert_eq!(calls.len(), 1);
    rig.answer(calls[0], vec![]);
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.turns, aproc.mailbox.len(), aproc.open_effects()), (2, 0, 0));

    // The log: a blob for the large output, then the turn's group, then each result with
    // its wake-up.
    use RecordType::{Attempt, Blob, Create, Intent, Msg, Result, Turn, Verdict};
    assert_eq!(
        rig.types(),
        [
            Create, Msg, Attempt, Blob, Turn, Verdict, Intent, Verdict, Intent, Msg, Result, Msg,
            Result, Msg, Attempt, Turn
        ]
    );
    let records = rig.records();
    let linked: Vec<bool> = records
        .iter()
        .map(|record| record.head().is_some_and(|head| head.group_continues()))
        .collect();
    // Turn, Verdict, Intent, Verdict are linked to the next record. The last Intent ends
    // the group. Each Result is linked to its Msg.
    assert_eq!(&linked[4..9], [true, true, true, true, false]);
    assert_eq!(&linked[10..14], [true, false, true, false]);
    let Payload::Turn(turn) = &records[4] else { panic!("a turn") };
    assert_eq!((turn.calls, turn.mailbox_upto), (2, 2));
    let Payload::Intent(intent) = &records[6] else { panic!("an intent") };
    assert_eq!(intent.key, sends[0].1);
    assert_eq!(intent.turn_sseq, 5);
}

#[test]
fn a_failed_call_is_retried_and_the_third_failure_holds_the_aproc() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 100_000);
    rig.post(apid, b"m1", b"hello");
    for attempt in 1..=3u16 {
        let calls = rig.run();
        assert_eq!(calls.len(), 1, "attempt {attempt}");
        rig.fail(calls[0]);
    }
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.state, aproc.held), (AprocState::Held, HeldReason::AttemptsExhausted));
    // Each failure with no usage report is charged its whole reservation.
    assert_eq!(aproc.spent_tokens, 3 * 1_124);
    assert_eq!(aproc.mailbox.len(), 1, "the message is still there");
    assert!(rig.run().is_empty());
    // A message to a held aproc queues. A release lets it run again.
    assert_eq!(rig.post(apid, b"m2", b"more"), Posted::Accepted { aseq: 10 });
    assert!(rig.run().is_empty());
    assert!(rig.kernel.signal(rig.now(), apid, Signal::Release));
    let calls = rig.run();
    assert_eq!(calls.len(), 1);
    rig.answer(calls[0], vec![]);
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.turns, aproc.mailbox.len(), aproc.failed_in_a_row), (1, 0, 0));
}

#[test]
fn the_budget_holds_an_aproc_before_it_overspends() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 1_300);
    rig.post(apid, b"m1", b"hello");
    let calls = rig.run();
    rig.answer(calls[0], vec![]);
    // 1,150 tokens are left, and one more call needs 1,124.
    rig.post(apid, b"m2", b"hello");
    let calls = rig.run();
    rig.answer(calls[0], vec![]);
    // 1,000 are left: not enough to reserve a call.
    rig.post(apid, b"m3", b"hello");
    assert!(rig.run().is_empty());
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.state, aproc.held), (AprocState::Held, HeldReason::Budget));
    assert_eq!((aproc.spent_tokens, aproc.budget_tokens), (300, 1_000));
}

#[test]
fn a_sleep_is_a_timer_and_its_firing_is_a_message() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 100_000);
    rig.post(apid, b"m1", b"hello");
    let calls = rig.run();
    rig.answer(calls[0], vec![Call::Sleep { nanos: 5_000_000_000 }]);
    let deadline = rig.kernel.next_deadline().expect("a timer is set");
    assert_eq!(rig.kernel.aproc(apid).expect("exists").timers(), 1);
    assert_eq!(rig.kernel.fire_timers(Nanos(deadline.0 - 1), 16), 0);
    assert!(rig.run().is_empty());
    rig.now = deadline.0;
    assert_eq!(rig.kernel.fire_timers(deadline, 16), 1);
    assert_eq!(rig.kernel.next_deadline(), None);
    let calls = rig.run();
    assert_eq!(calls.len(), 1, "the firing woke the aproc");
    rig.answer(calls[0], vec![]);
    let records = rig.records();
    let Some(Payload::Msg(firing)) = records.iter().rfind(|r| r.record_type() == RecordType::Msg)
    else {
        panic!("the firing is a message")
    };
    assert_eq!(firing.source, MsgSource::Timer);
    assert_eq!(rig.kernel.aproc(apid).expect("exists").timers(), 0);
}

#[test]
fn a_child_gets_part_of_the_budget_and_its_exit_reaches_the_parent() {
    let mut rig = Rig::new();
    let parent = rig.create(b"k1", 50_000);
    rig.post(parent, b"m1", b"hello");
    let calls = rig.run();
    rig.answer(calls[0], vec![Call::Spawn { budget_tokens: 20_000 }]);
    let child = rig.kernel.aprocs().find(|a| a.parent == Some(parent)).expect("a child").apid;
    assert_eq!(rig.kernel.aproc(child).expect("exists").budget_tokens, 20_000);
    assert_eq!(rig.kernel.aproc(parent).expect("exists").budget_tokens, 50_000 - 150 - 20_000);
    assert_eq!(rig.kernel.aproc(parent).expect("exists").children, 1);

    // The child runs on its first message, and exits.
    let calls = rig.run();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, child);
    rig.post(child, b"late", b"too late");
    rig.answer(calls[0], vec![Call::Exit]);
    assert_eq!(rig.kernel.aproc(child).expect("exists").state, AprocState::Exited);
    // The message that was waiting is dead-lettered, and so is one that arrives after.
    assert_eq!(rig.post(child, b"after", b"anyone?"), Posted::DeadLettered);
    // Its dead letter is not durable yet, so a repeat is told to try again.
    assert_eq!(rig.post(child, b"after", b"anyone?"), Posted::Committing);
    rig.flush();
    // Once it is durable a repeat is answered at once, and nothing more follows.
    assert_eq!(rig.post(child, b"after", b"anyone?"), Posted::Gone);
    assert_eq!(rig.post(child, b"late", b"too late"), Posted::Gone);
    assert_eq!(rig.take(|out| matches!(out, Outbound::Gone { .. }).then_some(())).len(), 2);
    assert_eq!(rig.kernel.stats().dead_letters, 2);

    // The parent hears of the exit as a message, and runs again.
    let calls = rig.run();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, parent);
    rig.answer(calls[0], vec![]);
    assert!(rig.kernel.settled());
}

#[test]
fn an_answer_that_no_slice_waits_for_is_dropped_at_the_gate() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 100_000);
    rig.post(apid, b"m1", b"hello");
    let calls = rig.run();
    let (_, attempt, boot) = calls[0];
    // Another attempt id, then another boot.
    rig.answer((apid, attempt + 1, boot), vec![]);
    rig.answer((apid, attempt, boot + 1), vec![]);
    assert_eq!(rig.kernel.stats().gate_drops, 2);
    assert_eq!(rig.kernel.aproc(apid).expect("exists").turns, 0);
    // A cancel ends the slice. The real answer then finds no slice.
    assert!(rig.kernel.signal(rig.now(), apid, Signal::Cancel));
    rig.flush();
    rig.answer(calls[0], vec![]);
    assert_eq!(rig.kernel.stats().gate_drops, 3);
    let aproc = rig.kernel.aproc(apid).expect("exists");
    assert_eq!((aproc.state, aproc.turns), (AprocState::Exited, 0));
    // The cancelled call is charged in full, and its message is dead-lettered.
    assert_eq!(aproc.spent_tokens, 1_124);
    assert_eq!(rig.kernel.stats().dead_letters, 1);
}

#[test]
fn recovery_rebuilds_the_state_the_log_defines() {
    let mut rig = Rig::new();
    let first = rig.create(b"k1", 100_000);
    let second = rig.create(b"k2", 100_000);
    rig.post(first, b"m1", b"hello");
    rig.post(second, b"m1", b"hello");
    let calls = rig.run();
    rig.answer(
        calls[0],
        vec![tool("search", EffectClass::Pure), Call::Sleep { nanos: 9_000_000_000 }],
    );
    rig.answer(calls[1], vec![Call::Spawn { budget_tokens: 5_000 }]);
    let sends = rig.sends();
    rig.kernel.tool_done(rig.now(), first, sends[0].1, ok(b"found"));
    rig.flush();
    for _ in 0..4 {
        for call in rig.run() {
            rig.answer(call, vec![]);
        }
    }
    assert!(rig.kernel.settled());
    let recovered = rig.recover();
    assert_eq!(recovered.state_hash(), rig.kernel.state_hash());
    assert_eq!(recovered.next_deadline(), rig.kernel.next_deadline());
    assert!(recovered.settled(), "nothing was open, so recovery stages nothing");
    assert_eq!(recovered.aprocs().count(), 3);
}

#[test]
fn recovery_closes_an_open_call_and_sends_an_open_effect_again() {
    let mut rig = Rig::new();
    let calling = rig.create(b"k1", 100_000);
    let waiting = rig.create(b"k2", 100_000);
    let doubtful = rig.create(b"k3", 100_000);
    for apid in [calling, waiting, doubtful] {
        rig.post(apid, b"m1", b"hello");
    }
    let calls = rig.run();
    // `waiting` and `doubtful` each commit a turn with one effect. `calling` gets no answer.
    rig.answer(calls[1], vec![tool("crm.update", EffectClass::Idempotent)]);
    rig.answer(calls[2], vec![tool("email.send", EffectClass::Irreversible)]);
    let sent = rig.sends();
    assert_eq!(sent.len(), 2);

    // The crash. Recovery runs with the next boot counter.
    let mut recovered = rig.recover();
    assert_eq!(recovered.stats().crashed_attempts, 1);
    assert_eq!(recovered.stats().resends, 1);
    let batch = recovered.seal(Nanos(rig.now + 1)).expect("recovery staged records");
    assert!(recovered.take_outbound().is_empty(), "the re-send waits for its record");
    recovered.on_durable(batch.sseq_last);
    let released = recovered.take_outbound();
    // The idempotent effect is sent again with the same key, as send 2.
    assert!(released.iter().any(|out| matches!(
        out,
        Outbound::ToolSend { apid, key, send: 2, .. } if *apid == waiting && *key == sent[0].1
    )));
    // The irreversible one is never sent again. Its aproc is held.
    assert!(
        !released
            .iter()
            .any(|out| matches!(out, Outbound::ToolSend { apid, .. } if *apid == doubtful))
    );
    let aproc = recovered.aproc(doubtful).expect("exists");
    assert_eq!((aproc.state, aproc.held), (AprocState::Held, HeldReason::InDoubt));
    // The call that never answered is charged in full, and its aproc can run again.
    let aproc = recovered.aproc(calling).expect("exists");
    assert_eq!((aproc.spent_tokens, aproc.failed_in_a_row, aproc.mailbox.len()), (1_124, 1, 1));
    assert_eq!(aproc.state, AprocState::Runnable);
    // An answer from before the crash carries the old boot, and is dropped.
    let old = calls[0];
    recovered.model_done(
        Nanos(rig.now + 2),
        old.0,
        old.1,
        old.2,
        ModelOutcome::Failed { reason: FailReason::Stalled, status: 0, usage: None },
    );
    assert_eq!(recovered.stats().gate_drops, 1);
}

#[test]
fn a_log_that_is_not_this_shards_chain_is_refused() {
    let mut rig = Rig::new();
    let apid = rig.create(b"k1", 100_000);
    rig.post(apid, b"m1", b"hello");
    let calls = rig.run();
    rig.answer(calls[0], vec![]);
    assert!(rig.log.len() >= 3);
    let recover = |batches: Vec<LoggedBatch<'_>>| {
        Kernel::recover(KernelConfig::dev(2), batches, Nanos(0)).map(|kernel| kernel.state_hash())
    };
    let whole: Vec<LoggedBatch<'_>> = rig.logged().collect();
    assert!(recover(whole.clone()).is_ok());
    // A batch is missing.
    let mut gap = whole.clone();
    gap.remove(1);
    assert!(matches!(recover(gap), Err(RecoverError::ChainBroken { .. })));
    // Two batches changed places.
    let mut swapped = whole.clone();
    swapped.swap(0, 1);
    assert!(matches!(recover(swapped), Err(RecoverError::ChainBroken { .. })));
    // One bit of a sealed payload changed.
    let mut bytes = rig.log[1].bytes.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let mut flipped = whole.clone();
    flipped[1].bytes = &bytes;
    assert!(matches!(recover(flipped), Err(RecoverError::Decode(_))));
    // The wrong boot counter gives the wrong nonce, so the seal does not open.
    let mut wrong_boot = whole.clone();
    wrong_boot[0].boot = 9;
    assert!(matches!(recover(wrong_boot), Err(RecoverError::Decode(_))));
    // Another shard's batch.
    let mut other = whole;
    other[0].shard = 5;
    assert_eq!(recover(other), Err(RecoverError::WrongShard));
}

// ----- parking (M0.4) -----

/// A cell with room for no aproc at all, so every quiet one is parked at once.
fn no_room() -> KernelConfig {
    let mut config = KernelConfig::dev(1);
    config.hot_aprocs = 0;
    config.park_after = 0;
    config
}

/// A store whose records are always on disk. The test plays the disk.
#[derive(Debug, Default)]
struct ColdPark(Rc<RefCell<BTreeMap<Apid, Vec<u8>>>>);

impl ParkStore for ColdPark {
    fn put(&mut self, apid: Apid, record: Vec<u8>) {
        self.0.borrow_mut().insert(apid, record);
    }

    fn take(&mut self, apid: Apid) -> Taken {
        if self.0.borrow().contains_key(&apid) { Taken::Cold } else { Taken::Missing }
    }

    fn peek(&self, apid: Apid) -> Option<Vec<u8>> {
        self.0.borrow().get(&apid).cloned()
    }
}

/// A rig whose aproc has had one turn and is quiet.
fn after_one_turn(kernel: Kernel) -> (Rig, Apid) {
    let mut rig = Rig::new();
    rig.kernel = kernel;
    let apid = rig.create(b"key", 100_000);
    assert!(matches!(rig.post(apid, b"m1", b"hello"), Posted::Accepted { .. }));
    rig.flush();
    let calls = rig.run();
    rig.answer(calls[0], Vec::new());
    (rig, apid)
}

#[test]
fn a_quiet_aproc_is_parked_and_a_message_brings_it_back() {
    let (mut rig, apid) = after_one_turn(Kernel::new(no_room()));
    let before = rig.kernel.state_hash();

    assert_eq!(rig.kernel.park(rig.now(), 64), 1);
    assert!(rig.kernel.is_parked(apid));
    assert!(rig.kernel.aproc(apid).is_none());
    assert_eq!(rig.kernel.residency(), (0, 1));
    // Parking changes where the aproc is, not what it is.
    assert_eq!(rig.kernel.state_hash(), before);
    assert!(rig.kernel.settled());

    // The record is in memory, so the message is taken at once.
    assert!(matches!(rig.post(apid, b"m2", b"again"), Posted::Accepted { .. }));
    assert!(!rig.kernel.is_parked(apid));
    rig.flush();
    assert_eq!(rig.run().len(), 1);
    assert_eq!(rig.kernel.stats().hydrations, 1);
    assert_eq!(rig.kernel.stats().cold_reads, 0);
}

#[test]
fn an_aproc_that_is_running_or_runnable_is_not_parked() {
    let mut rig = Rig::new();
    rig.kernel = Kernel::new(no_room());
    let apid = rig.create(b"key", 100_000);
    rig.post(apid, b"m1", b"hello");
    rig.flush();
    // Runnable: a message is waiting.
    assert_eq!(rig.kernel.park(rig.now(), 64), 0);
    let calls = rig.run();
    // In a slice: the model is answering.
    assert_eq!(rig.kernel.park(rig.now(), 64), 0);
    rig.answer(calls[0], Vec::new());
    assert_eq!(rig.kernel.park(rig.now(), 64), 1);
}

#[test]
fn an_aproc_used_a_moment_ago_is_not_parked() {
    let mut config = no_room();
    config.park_after = 10_000_000_000;
    let (mut rig, apid) = after_one_turn(Kernel::new(config));
    assert_eq!(rig.kernel.park(rig.now(), 64), 0);
    rig.now += 10_000_000_000;
    assert_eq!(rig.kernel.park(rig.now(), 64), 1);
    assert!(rig.kernel.is_parked(apid));
}

#[test]
fn what_arrives_during_a_cold_read_waits_for_the_record() {
    let disk = Rc::new(RefCell::new(BTreeMap::new()));
    let kernel = Kernel::new(no_room()).with_park(Box::new(ColdPark(Rc::clone(&disk))));
    let (mut rig, apid) = after_one_turn(kernel);
    assert_eq!(rig.kernel.park(rig.now(), 64), 1);
    // An aproc that has had one turn and waits for nothing: 81 bytes.
    assert_eq!(disk.borrow()[&apid].len(), 81);
    // What the first turn released is not what this test looks at.
    rig.out.clear();

    // The record is on disk: the message waits, and the kernel asks for the read once.
    assert_eq!(rig.post(apid, b"m2", b"again"), Posted::Waking);
    assert_eq!(rig.post(apid, b"m3", b"and again"), Posted::Waking);
    // Sending the same message again while it waits adds nothing.
    assert_eq!(rig.post(apid, b"m2", b"again"), Posted::Waking);
    rig.flush();
    let reads = rig.take(|out| matches!(out, Outbound::ColdRead { .. }).then_some(()));
    assert_eq!(reads.len(), 1);
    assert!(!rig.kernel.settled());
    // A repeat of an old message is answered from the index, without the record.
    assert!(matches!(rig.post(apid, b"m1", b"hello"), Posted::Duplicate { .. }));
    // Nothing was acknowledged yet.
    assert!(rig.take(|out| matches!(out, Outbound::Accepted { .. }).then_some(())).is_empty());

    let record = disk.borrow_mut().remove(&apid).expect("parked");
    rig.kernel.hydrated(rig.now(), apid, &record);
    rig.flush();
    let accepted = rig.take(|out| match out {
        Outbound::Accepted { msg_id, .. } => Some(*msg_id),
        _ => None,
    });
    // Both messages, in the order they arrived.
    assert_eq!(accepted, vec![keys::idempotency_hash(b"m2"), keys::idempotency_hash(b"m3")]);
    assert_eq!(rig.kernel.aproc(apid).expect("back in memory").mailbox.len(), 2);
    assert_eq!(rig.kernel.stats().cold_reads, 1);
}

#[test]
fn a_parent_learns_of_a_child_that_exited_while_it_was_on_disk() {
    let disk = Rc::new(RefCell::new(BTreeMap::new()));
    let mut rig = Rig::new();
    rig.kernel = Kernel::new(no_room()).with_park(Box::new(ColdPark(Rc::clone(&disk))));
    let parent = rig.create(b"key", 100_000);
    rig.post(parent, b"m1", b"hello");
    rig.flush();
    let calls = rig.run();
    rig.answer(calls[0], vec![Call::Spawn { budget_tokens: 5_000 }]);
    let child =
        rig.kernel.aprocs().find(|aproc| aproc.parent == Some(parent)).expect("spawned").apid;

    // The parent waits for its child and is parked. The child has a message and is not.
    assert_eq!(rig.kernel.park(rig.now(), 64), 1);
    assert!(rig.kernel.is_parked(parent) && !rig.kernel.is_parked(child));

    // The child exits while the parent's record is on disk.
    let calls = rig.run();
    rig.answer(calls[0], vec![Call::Exit]);
    let notice = keys::child_exit_msg_id(child);

    // A crash here: the notice was waiting for the read and is not in the log. Recovery
    // writes it.
    let recovered = rig.recover();
    let told = recovered.aproc(parent).expect("rebuilt");
    assert_eq!(told.mailbox.iter().filter(|m| m.msg_id == notice).count(), 1);

    // No crash: the read comes back, and the notice is appended then.
    let record = disk.borrow_mut().remove(&parent).expect("parked");
    rig.kernel.hydrated(rig.now(), parent, &record);
    rig.flush();
    let told = rig.kernel.aproc(parent).expect("back in memory");
    assert_eq!(told.mailbox.iter().filter(|m| m.msg_id == notice).count(), 1);
    assert_eq!(told.state, AprocState::Runnable);
}
