# M0 status

> Updated 2026-12-02. **No exit gate of M0 has passed.** This page says what each phase has in code, what its checks showed, and what is missing. The gates and their thresholds are in the milestone document and are not changed here.

## Per phase

| Phase | In the repository | Missing |
|---|---|---|
| **M0.1** Seam spike | The step mapping, confirmed on InfinityDB's real loop, timers, executor, clock and simulated disk. [Results](m0.1-seam-spike.md) | The run under InfinityDB's own `SimDriver`. The four upstream changes are drafted for InfinityDB and none is filed. The `inf-store` check is answered from InfinityDB's source and tests (yes at the store tier, not yet on a cell), and not yet by a test of Ember's own |
| **M0.2** Types and log format | Batches, record headers, the hash chain, sealing, all 26 payloads, body references, derived keys. Three fuzz targets. [The format](interfaces-m0.md) | The owner's review of the 21 decisions in section 10. The 24 CPU-hour fuzz run. The freeze |
| **M0.3** Kernel core | The aproc table, the mailbox with duplicate removal, the eight-state slice machine with typed gates, timers, spawn and exit, token budgets, the weighted picker, recovery from the log | InfinityDB's capped containers in place of `std` ones. The 256-byte aproc record (measured in M0.4). More than one shard per cell |
| **M0.4** Parking at L1 | Nothing | All of it |
| **M0.5** Simulator | One cell under power cuts and restarts, with a fake provider and fake tools. Oracles O1, O4, O6, O7, O10 and O13 and the determinism check, each with a planted bug. An independent walker for O7. A campaign runner for gate volumes | The fleet and the network. InfinityDB's `SimDriver`. The retry and event-stream gates, which need the edge. The CI lanes |
| **M0.6** Edge and dev loop | A strict HTTP/1.1 request parser and response writer, with a smuggling corpus and a fuzz target | Routing, server-sent events, the listener (needs `IoOp::Connect` upstream), `emberd dev`, `ember call`, `ember trace` |

## What the checks showed

The numbers are from 2026-12-02: `cargo test --workspace`, `cargo test -p ember-sim --features canary`, and the campaign runner in a release build.

**The simulated world** (`ember-sim/src/world.rs`). One seed makes clients, a fake model provider, fake tools, a disk, and a kernel on InfinityDB's loop.

| Run | Worlds | Result |
|---|---|---|
| No faults | 10,000 | 0 violations. 177,119 turns |
| Power cuts with restart | 10,000 | 0 violations. 13,236 restarts, 161,080 turns, 24,363 comparisons with the walker |
| Each seed twice | 2,000 | 0 traces differ |

**The walker** (`ember-sim/src/walker.rs`) is a second reader of the log. It follows the rules of [interfaces-m0.md](interfaces-m0.md) section 7.5 and shares no code with the kernel. After every power cut it is compared with what recovery rebuilt, and at rest with what the kernel held.

**Each check catches its planted bug.** A check counts only when a bug turns it red. Each bug ran in 2,000 worlds: 1,000 seeds, without faults and with power cuts.

| Check | Planted bug | Red in |
|---|---|---|
| O1 acknowledged means durable | Acknowledge before the record is durable | 2,000 of 2,000 worlds |
| O4 no effect without a durable intent | Send before the intent is durable | 1,885 |
| O6 no spend above the budget | Start a model call without charging it | 588 |
| O7 replay gives the same state | Change an aproc's state without a record | 1,965 |
| O7, by the walker | The same missing charge as O6. The kernel's own replay cannot see it | 2,000 |
| O10 each message consumed once | Advance the mailbox cursor without a turn | 1,316 |
| O13 progress | Drop the wake-up on some mailbox appends | 520 |
| Determinism | Release what leaves the kernel in the order of a map with a random hasher | 2,000 traces differ |

**Against the gate thresholds.** The gates stay open: the simulator has one cell and runs on the stand-ins below, and passing a gate is the owner's decision.

| Gates | Threshold | Measured |
|---|---|---|
| `acked_turn_loss_sim`, `intent_ordering_sim`, `budget_bound_sim`, `message_once_sim`, `replay_equivalence_sim`, `progress_sim` | 0 violations in 10,000 seeds | 0 in 10,000 worlds with power cuts |
| `replay_determinism` | 1,000 seeds run twice, identical traces | 0 of 2,000 worlds differ |
| `canaries_red` | 7 of 7 within 1,000 seeds each | 7 of 7 |

**A bug the oracles found.** On its first run O1 failed in 2 of 40 worlds. A request repeated while its first copy was still on its way to the disk was answered "duplicate", which told the client the message was accepted. A power cut then lost it. The kernel now answers "still committing" (the `409` of ADR-0005 D7) until the first copy is durable.

**Fuzzing**, short runs only: 25.7 million inputs on the batch decoder, 10.2 million on the payload decoder, 21.1 million on the HTTP parser. No crash. These are smoke runs, not the 24 CPU-hour gates.

## What stands in for something else

| Stand-in | For | Until |
|---|---|---|
| `DevLog` (`ember-kernel/src/devlog.rs`) | InfinityDB's cell log, with its segments, checkpoints and recovery | The durable-cell crate and the `EngineBatch` record exist upstream (ADR-0001 D5) |
| Ember's `SimDriver` | InfinityDB's `SimDriver`, with the simulated network | It moves out of `inf-sim` upstream |
| `std` collections in the kernel | InfinityDB's capped containers | M0.3 is finished |
| "Allow" for every policy check | Cedar, capabilities and labels | M2 |
| Re-send or hold, by class, at recovery | The full effect ledger | M2 |

## Known limits of what is there

- **One shard per cell, one tenant key generation.** Shard moves and key rotation are later milestones.
- **A batch has no size bound yet.** ADR-0004 D4 caps the body bytes of one iteration at 256 KiB and sends larger bodies to blob extents. The kernel writes any body as a `Blob` record.
- **A cancelled slice can still start its model call.** The call is charged in full and its answer is dropped, so no oracle breaks. The call itself is wasted.
- **O13 bounds progress in loop iterations** (60,000), not in the 120 virtual seconds of `progress_sim`.
- **Log time is the seal time.** A request staged between two loop iterations is indexed with the earlier clock value in memory. Only the edge of the 24-hour window can differ.
