# M0 status

> Updated 2026-12-02. **No exit gate of M0 has passed.** This page says what each phase has in code, what its checks showed, and what is missing. The gates and their thresholds are in the milestone document and are not changed here.

## Per phase

| Phase | In the repository | Missing |
|---|---|---|
| **M0.1** Seam spike | The step mapping, confirmed on InfinityDB's real loop, timers, executor, clock and simulated disk. [Results](m0.1-seam-spike.md) | The run under InfinityDB's own `SimDriver`. The four upstream changes are drafted for InfinityDB and none is filed. The `inf-store` check is answered from InfinityDB's source and tests (yes at the store tier, not yet on a cell), and not yet by a test of Ember's own |
| **M0.2** Types and log format | Batches, record headers, the hash chain, sealing, all 26 payloads, body references, derived keys. Three fuzz targets. [The format](interfaces-m0.md) | The owner's review of the 21 decisions in section 10. The 24 CPU-hour fuzz run. The freeze |
| **M0.3** Kernel core | The aproc table, the mailbox with duplicate removal, the eight-state slice machine with typed gates, timers, spawn and exit, token budgets, the weighted picker, recovery from the log | InfinityDB's capped containers in place of `std` ones. The 256-byte aproc record (measured in M0.4). More than one shard per cell |
| **M0.4** Parking at L1 | Quiet aprocs are parked as records of 81 bytes or more. A message, timer, signal or tool result brings one back, at once from memory or after a read from disk. What arrives during the read waits, in order. A density benchmark | The store itself: records stay in memory (`RamPark`), so there is no wake from disk outside the simulator. A budget in bytes in place of a count. Recovery that leaves parked aprocs parked, which needs checkpoints |
| **M0.5** Simulator | One cell under power cuts and restarts, with a fake provider and fake tools. Oracles O1, O4, O6, O7, O10 and O13, the retry check and the determinism check, with ten planted bugs. An independent walker for O7. A campaign runner for gate volumes | The fleet and the network. InfinityDB's `SimDriver`. The event-stream gate, which needs the edge. Retries across failover (M4). The CI lanes |
| **M0.6** Edge and dev loop | A strict HTTP/1.1 request parser and response writer, with a smuggling corpus and a fuzz target | Routing, server-sent events, the listener, `emberd dev`, `ember call`, `ember trace`. The listener needs nothing new from InfinityDB (`AcceptArm` exists). A call to a real model does (`IoOp::Connect`) |

## What the checks showed

The numbers are from 2026-12-02: `cargo test --workspace`, `cargo test -p ember-sim --features canary`, and the campaign runner in a release build.

**The simulated world** (`ember-sim/src/world.rs`). One seed makes clients, a fake model provider, fake tools, a disk, and a kernel on InfinityDB's loop.

| Run | Worlds | Result |
|---|---|---|
| No faults | 10,000 | 0 violations. 174,678 turns, 107,537 aprocs parked, 38,044 records read back from disk |
| Power cuts with restart | 10,000 | 0 violations. 13,290 restarts, 158,483 turns, 24,365 comparisons with the walker, 119,389 aprocs parked |
| Other seeds, both ways | 40,000 | 0 violations |
| Each seed twice | 2,000 | 0 traces differ |

Each world gives its cell room for 0 to 2 aprocs in memory, so aprocs are parked all the time, and half of the parked records are "on disk" when they are wanted again.

**The walker** (`ember-sim/src/walker.rs`) is a second reader of the log. It follows the rules of [interfaces-m0.md](interfaces-m0.md) section 7.5 and shares no code with the kernel. After every power cut it is compared with what recovery rebuilt, and at rest with what the kernel held.

**Each check catches its planted bug.** A check counts only when a bug turns it red. Each bug ran in 2,000 worlds: 1,000 seeds, without faults and with power cuts.

| Check | Planted bug | Red in |
|---|---|---|
| O1 acknowledged means durable | Acknowledge before the record is durable | 2,000 of 2,000 worlds |
| O4 no effect without a durable intent | Send before the intent is durable | 1,892 |
| O6 no spend above the budget | Start a model call without charging it | 596 |
| O7 replay gives the same state | Change an aproc's state without a record | 1,975 |
| O7, by the walker | The same missing charge as O6. The kernel's own replay cannot see it | 2,000 |
| O7, by the walker | Park an aproc without what it has spent | 1,745 |
| O10 each message consumed once | Advance the mailbox cursor without a turn | 1,276 |
| O13 progress | Drop the wake-up on some mailbox appends | 520 |
| O13 progress | Drop what arrives while a parked record is read from disk | 1,235 |
| Retry: a request sent again has one effect | Treat a repeated idempotency key as new | 2,000 |
| Determinism | Release what leaves the kernel in the order of a map with a random hasher | 2,000 traces differ |

O13 also checks, at rest, that every timer fired, that every effect has its result or is in doubt, and that every parent was told of each child that exited.

**Against the gate thresholds.** The gates stay open: the simulator has one cell and runs on the stand-ins below, and passing a gate is the owner's decision.

| Gates | Threshold | Measured |
|---|---|---|
| `acked_turn_loss_sim`, `intent_ordering_sim`, `budget_bound_sim`, `message_once_sim`, `replay_equivalence_sim`, `progress_sim` | 0 violations in 10,000 seeds | 0 in 10,000 worlds with power cuts |
| `replay_determinism` | 1,000 seeds run twice, identical traces | 0 of 2,000 worlds differ |
| `canaries_red` | 7 of 7 within 1,000 seeds each | 7 of 7, and three more |
| `retry_idempotency_sim` | 0 violations in 10,000 seeds, across crashes and failover | 0 in 10,000 worlds with power cuts. No failover yet |

**Two bugs the oracles found.**

1. On its first run O1 failed in 2 of 40 worlds. A request repeated while its first copy was still on its way to the disk was answered "duplicate", which told the client the message was accepted. A power cut then lost it. The kernel now answers "still committing" (the `409` of ADR-0005 D7) until the first copy is durable.
2. O13 failed in 1 of 10,000 worlds with power cuts. The kernel gave one answer, "gone", to two cases: a message it had just dead-lettered, and a repeat of one whose dead letter was already durable. A client whose `410` was lost in a power cut sent again and waited for ever, because the second case sends nothing more. An edge would have had to guess. The kernel now gives two answers: "dead-lettered, the `410` follows" and "gone, answer now".

**Density** (`cargo run --release -p ember-kernel --example density -- 1000000 park`), on an Apple M4 Pro laptop, not on the reference machine:

| Measure | Result | Gate |
|---|---|---|
| Resident memory per parked aproc, 1,000,000 parked | 346 bytes | `parked_1m`: at most 1,024 |
| The same aprocs kept in memory | 658 bytes | |
| Wake by a message, from memory, 10,000 wakes | p50 1.9 µs, p99 6.2 µs | `wake_p99`: under 10 ms from disk |

The parked records are in memory here, so this is not the `wake_p99` measurement: that one reads from disk.

**Fuzzing**, short runs only: 25.7 million inputs on the batch decoder, 10.2 million on the payload decoder, 21.1 million on the HTTP parser. No crash. These are smoke runs, not the 24 CPU-hour gates.

## What stands in for something else

| Stand-in | For | Until |
|---|---|---|
| `DevLog` (`ember-kernel/src/devlog.rs`) | InfinityDB's cell log, with its segments, checkpoints and recovery | The durable-cell crate and the `EngineBatch` record exist upstream (ADR-0001 D5) |
| Ember's `SimDriver` | InfinityDB's `SimDriver`, with the simulated network | It moves out of `inf-sim` upstream |
| `std` collections in the kernel | InfinityDB's capped containers | M0.3 is finished |
| `RamPark` (`ember-kernel/src/park.rs`) | `inf-store`'s tiered table, which moves cold records to disk | The tier can be driven from a cell without `inf-server` |
| "Allow" for every policy check | Cedar, capabilities and labels | M2 |
| Re-send or hold, by class, at recovery | The full effect ledger | M2 |

## Known limits of what is there

- **One shard per cell, one tenant key generation.** Shard moves and key rotation are later milestones.
- **A batch has no size bound yet.** ADR-0004 D4 caps the body bytes of one iteration at 256 KiB and sends larger bodies to blob extents. The kernel writes any body as a `Blob` record.
- **A cancelled slice can still start its model call.** The call is charged in full and its answer is dropped, so no oracle breaks. The call itself is wasted.
- **Recovery brings every aproc into memory.** It replays the whole log, because there are no checkpoints yet. ADR-0003 D5 wants parked aprocs to stay parked.
- **What waits for a cold read has no bound.** A repeat of a waiting message adds nothing, but many different messages to one aproc during one read all wait in memory.
- **The parking budget is a count of aprocs,** not bytes.
- **O13 bounds progress in loop iterations** (60,000), not in the 120 virtual seconds of `progress_sim`.
- **Log time is the seal time.** A request staged between two loop iterations is indexed with the earlier clock value in memory. Only the edge of the 24-hour window can differ.
