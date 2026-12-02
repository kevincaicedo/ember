# M0 status

> Updated 2026-12-01. **No exit gate of M0 has passed.** This page says what each phase has in code, what its checks showed, and what is missing. The gates and their thresholds are in the milestone document and are not changed here.

## Per phase

| Phase | In the repository | Missing |
|---|---|---|
| **M0.1** Seam spike | The step mapping, confirmed on InfinityDB's real loop, timers, executor, clock and simulated disk. [Results](m0.1-seam-spike.md) | The run under InfinityDB's own `SimDriver`. The `inf-store` check. The four upstream ADRs |
| **M0.2** Types and log format | Batches, record headers, the hash chain, sealing, all 26 payloads, body references, derived keys. Three fuzz targets. [The format](interfaces-m0.md) | The owner's review of the 21 decisions in section 10. The 24 CPU-hour fuzz run. The freeze |
| **M0.3** Kernel core | The aproc table, the mailbox with duplicate removal, the eight-state slice machine with typed gates, timers, spawn and exit, token budgets, the weighted picker, recovery from the log | InfinityDB's capped containers in place of `std` ones. The 256-byte aproc record (measured in M0.4). More than one shard per cell |
| **M0.4** Parking at L1 | Nothing | All of it |
| **M0.5** Simulator | One cell under power cuts and restarts, with a fake provider and fake tools. Oracles O1, O4, O6, O7, O10 and O13, each with a planted bug | The fleet and the network. InfinityDB's `SimDriver`. An independent walker for O7. The seed volumes of the gates. The determinism check on full traces |
| **M0.6** Edge and dev loop | A strict HTTP/1.1 request parser and response writer, with a smuggling corpus and a fuzz target | Routing, server-sent events, the listener (needs `IoOp::Connect` upstream), `emberd dev`, `ember call`, `ember trace` |

## What the checks showed

Every number is from `cargo test --workspace` and `cargo test -p ember-sim --features canary` on 2026-12-01.

**The simulated world** (`ember-sim/src/world.rs`). One seed makes clients, a fake model provider, fake tools, a disk, and a kernel on InfinityDB's loop.

| Run | Worlds | Result |
|---|---|---|
| No faults | 300 | 0 violations. 5,319 turns, 1,818 effects sent, 149 aprocs held, 25 dead letters |
| Power cuts with restart | 600 | 0 violations. 741 restarts, 9,796 turns, 263 effects sent again, 860 stale answers dropped at a gate |
| The same seed twice | 120 | 120 identical trace hashes |

**Each oracle catches its planted bug.** A check counts only when a bug turns it red.

| Oracle | Planted bug | Red in |
|---|---|---|
| O1 acknowledged means durable | Acknowledge before the record is durable | 400 of 400 worlds |
| O4 no effect without a durable intent | Send before the intent is durable | 384 of 400 |
| O6 no spend above the budget | Start a model call without charging it | 108 of 400 |
| O7 replay gives the same state | Change an aproc's state without a record | 383 of 400 |
| O10 each message consumed once | Advance the mailbox cursor without a turn | 287 of 400 |
| O13 progress | Drop the wake-up on some mailbox appends | 119 of 400 |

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
- **O7 compares the kernel with its own replay.** ADR-0014 asks for an independent walker.
- **Log time is the seal time.** A request staged between two loop iterations is indexed with the earlier clock value in memory. Only the edge of the 24-hour window can differ.
