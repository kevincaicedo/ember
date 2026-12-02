# Ember

Ember is an agent kernel: one binary that runs AI agents as durable records instead of running programs. An agent's state lives in a log, so a crash at any point either keeps a turn or never acknowledged it.

Ember runs inside the cells of [InfinityDB](https://github.com/kevincaicedo/infinitydb), a thread-per-core database engine. It shares InfinityDB's loop, timers and log parts, and adds no loop step of its own.

> **Status: milestone M0, in progress. No exit gate has passed, and nothing here is usable yet.** What exists and what is missing is in [docs/m0-status.md](docs/m0-status.md).

## Two products, one name

| Product | What it is | Where |
|---|---|---|
| **Ember** | The agent kernel and runtime | This repository |
| **Ember Sandboxes** | Disposable microVMs for coding agents | Its own repository, not started |

They are built and sold separately. Later, sandboxes can run inside Ember's runtime and cloud as its "hands".

## What works today

| Crate | What it holds |
|---|---|
| `ember-types` | The aproc identifier, and log format v1: batches, record headers, the payloads of all 26 record types, the shard hash chain, sealing with AES-256-GCM-SIV, body references and derived keys |
| `ember-kernel` | The kernel core without I/O (`kernel`): the aproc table, the mailbox, the slice machine, timers, spawn and exit, token budgets, parking and recovery. `KernelPlane` (`cell`), which runs it on InfinityDB's loop. `DevLog`, a stand-in for InfinityDB's cell log |
| `ember-sim` | A seeded world: clients, a fake model provider, fake tools, a disk that loses power, and a kernel that restarts from its log. Six oracles and a determinism check watch it from outside, and nine planted bugs show that each one can turn red. A second reader of the log checks what the kernel rebuilds |
| `ember-edge` | A strict HTTP/1.1 request parser and response writer, without I/O |

- The log format is written down in [docs/interfaces-m0.md](docs/interfaces-m0.md). It is a draft: section 10 lists the decisions to review before it freezes.
- The seam spike's results are in [docs/m0.1-seam-spike.md](docs/m0.1-seam-spike.md).

## Build and test

Ember uses the same pinned toolchain as InfinityDB (Rust 1.95.0). `rustup` installs it from `rust-toolchain.toml`.

```sh
cargo test --workspace                      # every test
cargo test -p ember-sim --features canary   # the same checks, with the planted bug compiled in
cargo run --release -p ember-sim --example campaign -- --seeds 10000   # many worlds, on every core
cargo run --release -p ember-kernel --example density -- 1000000 park   # memory per parked aproc
cargo clippy --workspace --all-targets
python3 scripts/check-dep-dag.py            # the dependency rules
cargo +nightly fuzz run batch_decode        # also payload_decode and http_parse, with cargo-fuzz
```

A failing simulator test prints its seed. `run_world(seed, options)` replays it exactly.

## InfinityDB

Every `inf-*` dependency is pinned to one InfinityDB revision in `Cargo.toml`. To build against a checkout on your machine, copy `.cargo/config.example.toml` to `.cargo/config.toml` and set the paths.

Ember may use only the InfinityDB crates listed in [docs/dep-dag.toml](docs/dep-dag.toml), and never `inf-server` or `inf-wire`. CI checks this.

## Rules for code that runs on a cell

These come from InfinityDB and apply to `ember-kernel`:

- No locks, channels, threads, `tokio` or `sleep`.
- No wall clock and no ambient randomness. Time comes from the loop, randomness from a seed.
- Work is charged in deterministic units, never in elapsed time.
- A check is not done until a planted bug turns it red.

## License

Apache-2.0. See [LICENSE](LICENSE).
