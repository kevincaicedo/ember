# Interfaces frozen in M0

> **Status:** draft. Everything below is implemented and tested. Section 10 lists the decisions that need a review first. The format freezes when phase M0.2 ends; after that, a change needs a new format version and a migration, because M1 records partner traffic in it.

This document is the written form of what `ember-types` implements. Where it says **decided here**, the ADRs leave the detail open and this document settles it.

## 1. Byte rules

- Every integer is little-endian and has a fixed width.
- No field has the width of a machine word.
- The bytes are identical on x86-64 and arm64.

## 2. The aproc id

Defined by ADR-0005 D1.

```
apid  = group: u16 | slot: u16 (below 16,384) | local: u64      12 bytes, each field big-endian
local = owner_epoch: u24 | counter: u40
text  = "ap_" + 20 base32 characters                            23 characters
```

- **Binary order equals numeric order**, which is why the binary form is big-endian.
- **Text (decided here):** Crockford's alphabet in lower case, `0123456789abcdefghjkmnpqrstvwxyz`. The 96 bits are written as one number in 20 characters, so the first character is `0` or `1`.
- **Parsing (decided here):** either case is read, and so are Crockford's aliases (`i` and `l` as `1`, `o` as `0`). Output is always the canonical lower-case form.

## 3. The batch

Defined by ADR-0004 D1 and D2. One batch holds the records one shard staged in one loop iteration. It is the `bytes` of one `EngineBatch { engine: u8, shard: u32, owner_epoch: u64, bytes }`.

```
batch        = shard header (50 bytes) + records
shard header = fmt: u16 | sseq_first: u64 | count: u32 | prev_hash: [u8; 32] | key_id: u32
record       = type: u16 | ver: u8 | len: u32 | tenant: u32 | sseq: u64 | payload: [u8; len]
```

| Field | Meaning |
|---|---|
| `fmt` | The batch format. This document defines format 1 |
| `sseq_first`, `count` | The batch holds `count` records with `sseq` values `sseq_first`, `sseq_first + 1`, and so on, with no gap |
| `prev_hash` | The chain hash of the shard's previous batch, or the genesis hash (section 5) |
| `key_id` | The key generation the batch's sealed payloads use (section 6) |
| `type` | The record type's tag (section 4). Bit 15 marks a record that a reader may skip if it does not know the type |
| `ver` | The version of the payload's encoding |
| `len` | The payload's length, the seal's 16-byte tag included |
| `tenant` | The tenant the record belongs to. 0 for a record that belongs to the shard |
| `sseq` | The record's position in its shard. Assigned at seal, final at commit |

**A reader accepts a batch only if all of these hold:**

1. `fmt` is a format it knows.
2. It holds exactly `count` records and no byte more.
3. The `sseq` values have no gap.
4. Every `len` stays inside the batch.
5. Every type is known, or has bit 15 set.
6. The batch is at most 64 MiB (**decided here**: InfinityDB's largest staging buffer).

A batch that fails is never used. The cell stops, or in M4 a follower refetches it.

## 4. Record types

The tags are frozen. A tag is never reused, and a new type is a version event (ADR-0004 D10).

| Tag | Type | Sealed | Tag | Type | Sealed |
|---|---|---|---|---|---|
| 1 | `Create` | yes | 14 | `CapRevoke` | yes |
| 2 | `Msg` | yes | 15 | `Compact` | yes |
| 3 | `Attempt` | yes | 16 | `Spawn` | yes |
| 4 | `AttemptFailed` | yes | 17 | `Fork` | yes |
| 5 | `Turn` | yes | 18 | `Snapshot` | yes |
| 6 | `Verdict` | yes | 19 | `State` | yes |
| 7 | `Intent` | yes | 20 | `Moved` | yes |
| 8 | `EffectAttempt` | yes | 21 | `Blob` | yes |
| 9 | `InDoubt` | yes | 22 | `PrefixRef` | yes |
| 10 | `Resolution` | yes | 23 | `Fence` | no |
| 11 | `Evidence` | yes | 24 | `EpochStart` | no |
| 12 | `Result` | yes | 25 | `Truncate` | no |
| 13 | `CapGrant` | yes | 26 | `DeadLetter` | yes |

**Which records are sealed (decided here).** ADR-0004 D2 seals a payload "when the record carries tenant data". The three records that describe a shard's ownership (`Fence`, `EpochStart`, `Truncate`) are plaintext with tenant 0, because a member must read them before it holds any tenant key. Every other type is sealed.

The payload of each type is in section 7.

## 5. The hash chain

Defined by ADR-0004 D3. The chain belongs to the shard, so it survives a move.

```
chain hash of a batch = BLAKE3(prev_hash ‖ shard ‖ owner_epoch ‖ sseq_first ‖ count ‖ the batch as written)
genesis               = BLAKE3("ember-shard-genesis" ‖ fleet_id ‖ group ‖ shard_index)
```

- `shard` (u32) and `owner_epoch` (u64) come from the `EngineBatch` that carries the batch.
- "The batch as written" is every byte of the batch: its header, and its records with their ciphertext.
- **Widths (decided here):** `fleet_id` is 16 bytes, `group` and `shard_index` are u16. `shard = group << 16 | shard_index`, as in ADR-0005 D1.

## 6. Sealing

Defined by ADR-0004 D7.

| Part | Value |
|---|---|
| Cipher | AES-256-GCM-SIV |
| Sealed payload | The ciphertext, then the 16-byte tag |
| Nonce | The first 12 bytes of `BLAKE3(key_id: u32 ‖ shard: u32 ‖ owner_epoch: u64 ‖ boot: u64 ‖ sseq: u64 ‖ part: u32)` |
| Associated data | `tenant: u32 ‖ shard: u32 ‖ sseq: u64 ‖ owner_epoch: u64 ‖ type: u16 ‖ ver: u8`, 27 bytes |

- **`boot`** is the owner's boot counter: persisted, and incremented on every start. An `sseq` reused after a restart therefore gets a new nonce.
- **`part`** is 0 for a record's own payload, and the part number for a body stored in parts.
- **`type` in the associated data (decided here)** is the type field as written, bit 15 included.
- **The key (decided here).** The shard header names one key generation, and a batch can hold records of several tenants. Each tenant's key is derived from the generation's key: `BLAKE3 derive_key("ember log v1 tenant data key", generation_key ‖ tenant: u32)`.

Sealing is deterministic. The same payload at the same position gives the same bytes, which keeps a simulated run replayable.

## 7. Record payloads

Implemented in `ember-types/src/payload.rs` and `wire.rs`. The ADRs name the record types and some of their fields. They give no byte layout, so **every layout in this section is decided here**. Section 10 lists the choices that are more than a width.

Every payload below is **version 1** (`ver = 1`). A change to one record's payload is a new `ver` for that record. A reader refuses a version it does not know.

### 7.1 Field encodings

| Notation | Bytes |
|---|---|
| `u8`, `u16`, `u32`, `u64` | Little-endian |
| `bool` | One byte, 0 or 1 |
| `hash16`, `hash32` | 16 or 32 raw bytes |
| `apid` | 12 bytes, as in section 2 |
| `text` | `len: u8`, then UTF-8. At most 255 bytes |
| `bytes` | `len: u16`, then the bytes |
| `[T]` | `count: u16`, then the items |
| `T?` | One byte 0, or one byte 1 and then `T` |
| `body`, `Ref` | As in section 8 |
| `taint` | `secrecy: [u8; 16]` (a little-endian `u128`) + `untrusted: bool` + `spill: [u32]` |
| a code | One byte from a table in 7.4 |

- **Every value has one byte form.** A reader refuses any other: a `bool` of 2, an unknown code, a `taint` whose `spill` is not ascending, text that is not UTF-8, a byte left over. So decoding and encoding again gives the same bytes. A fuzz target checks this.
- **Taint.** Secrecy labels are numbered per tenant. Label `n` below 128 is bit `n` of `secrecy`. A label from 128 up is a number in `spill`, ascending with no repeat. Integrity is the `untrusted` flag.
- **Time.** A time is a `u64` of nanoseconds since the Unix epoch on the owner's clock. A duration is a `u64` of nanoseconds.
- **Money.** A cost is a `u64` of millionths of a US dollar.

### 7.2 The head of an aproc record

22 of the 26 types belong to an aproc. Their payload starts with a 29-byte head:

```
head = apid | aseq: u64 | time: u64 | flags: u8
```

| Field | Meaning |
|---|---|
| `apid` | The aproc the record belongs to |
| `aseq` | The record's position in its aproc: 1 for `Create`, then no gap. It names client event ids (`<owner_epoch>.<aseq>`) |
| `time` | Log time: the owner's clock when the batch was sealed. The same for every record of a batch. The 24-hour idempotency window is measured in it |
| `flags` | Bit 0: the next record of the batch belongs to the same record group. Any other bit is refused |

- **`aseq` is assigned at seal**, with `sseq`, and is final at commit. It sits inside the seal, so it cannot be filled in later.
- **A record group** is a run of consecutive aproc records of one batch, joined by bit 0. A batch is admitted whole, so a group is too. The groups are: a `Turn` with its `Verdict`, `Intent`, `Spawn` and same-shard `Create` records; a `Result` with the `Msg` that wakes the aproc.
- `Blob`, `Fence`, `EpochStart` and `Truncate` have no head.

### 7.3 The payloads

Fields are in byte order. `head` is 7.2.

```
Create        = head | key: hash16 | body_hash: hash16 | agent: text | agent_version: u32
              | parent: apid? | class | durability | subject: bytes | taint
              | budget_tokens: u64 | budget_micros: u64

Msg           = head | msg_id: hash16 | body_hash: hash16 | source | sender: apid? | taint
              | tokens: u32 | body

Attempt       = head | attempt: u16 | model: text | est_input_tokens: u32
              | max_output_tokens: u32 | est_cost: u64

AttemptFailed = head | attempt_aseq: u64 | reason | status: u16 | usage_reported: bool
              | usage | cost: u64

Turn          = head | attempt_aseq: u64 | model: text | stop | usage | cost: u64
              | price_table: u32 | prompt_hash: hash32 | api_version: text | betas: text
              | mailbox_upto: u64 | taint | policy: u32 | calls: u16 | timers: [timer_op]
              | duration_ms: u32 | output: body

Verdict       = head | turn_aseq: u64 | call: u16 | action: syscall | outcome | reason: held
              | bundle: u32 | entities: u32 | policies: [u32] | caps: [u64]
              | args_hash: hash16 | taint_hash: hash16 | budget_tokens: u64 | budget_micros: u64

Intent        = head | turn_sseq: u64 | call: u16 | key: hash16 | action: syscall | class: effect
              | tool: text | args_hash: hash16 | send_deadline: u64 | settle_window: u64
              | key_window: u64 | cache: u64? | args: body

EffectAttempt = head | key: hash16 | attempt: u16 | kind: send | send_deadline: u64

InDoubt       = head | key: hash16 | reason: doubt

Resolution    = head | key: hash16 | outcome: decision | args_hash: hash16 | taint_hash: hash16
              | by: bytes | evidence: body

Evidence      = head | key: hash16 | kind: evidence | by: bytes | taint | body

Result        = head | key: hash16 | status: result | code: u32 | cache: u64? | taint
              | cost: u64 | output: body

CapGrant      = head | cap: u64 | parent: u64 | action: text | resource: text
              | resource_is_prefix: bool | constraints: bytes | expires_at: u64

CapRevoke     = head | cap: u64 | by: bytes

Compact       = head | upto: u64 | turn_aseq: u64 | taint | summary: body

Spawn         = head | child: apid | index: u16 | budget_tokens: u64 | budget_micros: u64

Fork          = head | from: apid | at: u64 | live_effects: bool

Snapshot      = head | snapshot: hash16 | kind: snapshot | size: u64 | manifest: body

State         = head | from: state | to: state | reason: held | signal | key: hash16?
              | by: bytes | detail: body

Moved         = head | to: apid | last_old_aseq: u64 | first_new_aseq: u64

Blob          = the body's bytes, and nothing else

PrefixRef     = head | attempt_aseq: u64 | segments: [hash32]

Fence         = shard: u32 | owner_epoch: u64
EpochStart    = owner_epoch: u64 | sseq: u64 | prev_hash: hash32
Truncate      = shard: u32 | after_sseq: u64 | owner_epoch: u64

DeadLetter    = head | msg_id: hash16 | body_hash: hash16 | source | sender: apid?
              | reason: dead | taint | body

usage    = input: u32 | output: u32 | cache_read: u32 | cache_write: u32
timer_op = timer: u64 | at: u64          at = 0 cancels the timer
```

**What the less obvious fields mean:**

| Field | Meaning |
|---|---|
| `Create.key`, `Msg.msg_id` | The hash of the request's idempotency key. The index of keys is rebuilt from these |
| `Create.body_hash`, `Msg.body_hash` | The hash of the request's body. The same key with another body gets `422` |
| `Msg.tokens` | The estimated input tokens. A slice takes messages up to a token cap, so replay needs the number the owner used |
| `Attempt.head.aseq` | The attempt's id. `AttemptFailed`, `Turn` and `PrefixRef` point at it with `attempt_aseq` |
| `Turn.mailbox_upto` | The mailbox cursor after the turn: the `aseq` of the last message it consumed |
| `Turn.usage`, `Turn.cost` | The budget settlement. They replace the estimate of the turn's `Attempt` |
| `Turn.policy` | The policy bundle version that allowed the turn's pure reads, which get no `Verdict` |
| `Turn.calls` | The number of tool calls in the output. `Verdict.call` and `Intent.call` index them |
| `Turn.timers` | The timers the turn set or cancelled. This is how a timer becomes durable |
| `Verdict.turn_aseq`, `Verdict.call` | 0 and 65,535 for a verdict that belongs to no tool call, such as the one for `model.complete` |
| `Intent.turn_sseq`, `Intent.call` | Two inputs of the effect key (ADR-0008 D4) |
| `Intent.key` | The effect's idempotency key, computed once. It is also the `effect_id` of the API |
| `Intent.cache`, `Result.cache` | For a result served from the cache, the `sseq` of the cached `Result` |
| `Compact.upto` | The summary stands for the aproc's records up to this `aseq` |
| `Fork` | Written in the fork's own log, after its `Create`. A fork never writes to its parent's log |
| `State` | Written only for a change that is a decision: held, released, exited, moving. `InSlice` and `Parked` are never logged |
| `EpochStart.sseq`, `prev_hash` | The last `sseq` of the adopted tail, and the chain hash of its last batch |
| `Truncate.owner_epoch` | The epoch that superseded the dropped batches |

### 7.4 Code tables

A code is frozen. A new value is a new `ver` of the records that carry it.

| Table | Codes |
|---|---|
| `class` | 0 real-time, 1 interactive, 2 background |
| `durability` | 1 local, 2 zone, 3 region |
| `state` | 1 Created, 2 Runnable, 3 InSlice, 4 Awaiting, 5 Parked, 6 Held, 7 Exited, 8 Moving |
| `held` | 0 none, 1 in_doubt, 2 approval, 3 taint, 4 budget, 5 tool_degraded, 6 revocation_stale, 7 policy_crash, 8 attempts_exhausted, 9 signal |
| `signal` | 0 none, 1 cancel, 2 hold, 3 release |
| `source` | 1 client, 2 timer, 3 aproc, 4 effect, 5 webhook, 6 human, 7 child |
| `reason` of `AttemptFailed` | 1 rate_limited, 2 provider_error, 3 stalled, 4 truncated, 5 signal, 6 hedge_lost, 7 disconnected, 8 crashed, 9 rejected, 10 late |
| `stop` | 1 end_turn, 2 tool_use, 3 max_tokens, 4 stop_sequence, 5 refusal, 6 pause, 255 other |
| `outcome` | 1 allow, 2 queued, 3 held, 4 deny |
| `effect` | 1 pure, 2 idempotent, 3 compensable, 4 irreversible, 5 unknown |
| `send` | 1 resend, 2 status, 3 undo |
| `doubt` | 1 deadline, 2 key_window, 3 transport |
| `decision` | 1 done, 2 not_done, 3 compensate, 4 approved, 5 denied |
| `evidence` | 1 late_outcome, 2 status_reply, 3 human_note |
| `result` | 1 ok, 2 tool_error, 3 deadline, 4 stub, 5 cancelled |
| `snapshot` | 1 hands |
| `dead` | 1 exited |
| `syscall` | model 1–4: complete, embed, transcribe, speak. context 10–13: assemble, compact, read, log.read. process 20–24: spawn, fork, exit, signal, wait. time 30–33: sleep, sleep_until, subscribe, yield. effects 40–43: tool.call, tool.subscribe, net.fetch, human.ask. memory 50–54: get, put, scan, search, share. hands 60–63: acquire, exec, fs, release. capability 70–73: list, attenuate, delegate, revoke |

### 7.5 What each record does to an aproc

This is the state a log defines. The kernel must hold exactly this after it replays a log, and the simulator checks it with a second reader that shares no code with the kernel (`ember-sim/src/walker.rs`, oracle O7).

Every aproc record first sets the aproc's `aseq` to the record's `aseq`, and its head to the record's `sseq`. Then:

| Record | Effect on the aproc |
|---|---|
| `Create` | The aproc exists: tenant from the record header, `parent`, `class`, a budget of `budget_tokens`, cursor 0, nothing spent, not held |
| `Msg` | The message joins the mailbox with its `tokens`. With source `timer`, the timer whose id is the low 8 bytes of `msg_id` is cleared |
| `DeadLetter` | The message with that `msg_id` leaves the mailbox |
| `Attempt` | Reserves `est_input_tokens + max_output_tokens`: the budget drops by that much. The attempt is open |
| `AttemptFailed` | Settles the open attempt (below). The count of failed attempts in a row rises by 1, unless the reason is `hedge_lost` |
| `Turn` | Settles the open attempt. Failed attempts in a row become 0, turns rise by 1, and the cursor becomes `mailbox_upto`. Messages at or before the cursor leave the mailbox. Each `timer_op` sets its timer, or clears it when `at` is 0 |
| `Intent` | The effect `key` is open, sent once |
| `EffectAttempt` | The effect's send number becomes `attempt` |
| `InDoubt` | The effect is in doubt |
| `Result` | The effect is closed |
| `Spawn` | The budget drops by `budget_tokens`, and children rise by 1 |
| `State` | The lifecycle becomes `to` and the held reason becomes `reason`. `exited` clears every timer |
| Any other | Nothing more |

**Settling** an attempt replaces its reservation with what was used. `used` is the sum of the four `usage` fields. The budget gets back `reserved - used`, or nothing when more was used than reserved, and `spent` rises by `used`.

Rules a log never breaks:

- `Create` is at `aseq` 1, and every later record of the aproc is at the next `aseq`.
- A record names an aproc that a `Create` made.
- One attempt is open at a time. `AttemptFailed` and `Turn` name the open one.
- `EffectAttempt`, `InDoubt` and `Result` name an open effect. An `Intent` opens a key that is not open.
- `Turn.mailbox_upto` never moves back.

## 8. Bodies

Defined by ADR-0004 D2 and D4.

```
Ref  = sseq: u64 | part: u32 | offset: u32 | len: u32          20 bytes
body = 0: u8 | len: u16 | bytes        an inline body, at most 4 KiB
     | 1: u8 | Ref                     a stored body
```

- `offset` counts from the start of the referenced record's decrypted payload.
- **Widths of `part`, `offset` and `len` (decided here):** u32 each. A part is at most 1 MiB and an extent at most 1 GiB.

## 9. What is not frozen

`DevLog`'s frame format (`ember-kernel/src/devlog.rs`) is a stand-in for InfinityDB's cell log and will be replaced by it. Nothing may depend on its bytes.

## 10. Decisions to review before the freeze

The ADRs leave these open, or two of them disagree. This document picks one answer for each so that M0.3 can be built. **Each one needs the owner's yes before M0.2 ends**, because a frozen format is expensive to change.

| # | Question | Answer taken here | Source of the gap |
|---|---|---|---|
| 1 | Where is the commit time? The shard header has no time field | In the head of every aproc record (`time`), 8 bytes each | ADR-0005 D7 needs "the commit time recorded with the record" |
| 2 | How is a record group marked? | Bit 0 of the head's `flags` | ADR-0003 D2 step 6 defines the group, ADR-0004 gives the header no group field |
| 3 | How are the mailbox cursor advance and the budget settlement written? | As fields of `Turn`: `mailbox_upto`, and `usage` with `cost` | ADR-0003 D2 names both as parts of the group, with no record type |
| 4 | What does the mailbox cursor count? | The `aseq` of the last consumed `Msg` | Not stated |
| 5 | How does a timer become durable? | `Turn.timers`. A firing is a `Msg` with source `timer` | ADR-0001 D8 says entries are in the log, and names no record |
| 6 | When is `aseq` assigned? | At seal, final at commit | ADR-0005 D8 says "at commit". ADR-0004 puts it inside the seal |
| 7 | A signal (`cancel`, `hold`, `release`) | A `State` record with `signal`, `key` and `by` | ADR-0005 D7 names a `Signal` record. ADR-0004's list has none |
| 8 | The start of a group move | A `State` record to `Moving` | ADR-0005 D5 says "commits `Moving`". ADR-0004's list has none |
| 9 | A gate-mode disconnect | `AttemptFailed` with reason `disconnected` | ADR-0007 says "records `Aborted`". ADR-0004's list has none |
| 10 | An approval or a denial of a held call | A `Resolution` with outcome `approved` or `denied` | ADR-0009's oracle O12 needs "a matching approval record" |
| 11 | A call that policy denies | Its `Verdict` is its outcome. No `Intent` and no `Result` | ADR-0003 D3 speaks of "a synthetic error (deadline, deny)" |
| 12 | An `Attempt` left open by a crash | Recovery writes `AttemptFailed` with reason `crashed`, settled at the full estimate | ADR-0003 D5 counts failed attempts, and names no record |
| 13 | Which log holds `Fork`? | The fork's own, after its `Create` | Oracle O8's planted bug is a write into the parent's log |
| 14 | The message id | 16 bytes. For a client message, the hash of the idempotency key. For a timer, the timer's id | ADR-0003 says "deduplicated by message ID". ADR-0005 D7 speaks of key hashes |
| 15 | Units | Time and durations in nanoseconds. Money in millionths of a US dollar. Tokens as `u32` per call | Not stated. The old LLD has `usd_micros` |
| 16 | The agent version | A name (`text`) and a `u32` version | Not stated |
| 17 | `subject`, `by`, `CapGrant.constraints`, `Snapshot.manifest` | Opaque bytes in version 1. M2 and M3 define what is inside | Not stated |
| 18 | `Truncate.owner_epoch` | The epoch that superseded the dropped batches | ADR-0004 D5 has the field. ADR-0012 D5 writes the record without it |
| 19 | The cost record of M1 | Not a record. A view over `Attempt`, `AttemptFailed` and `Turn` | M1 freezes "the cost record schema" after this format freezes |
| 20 | Hashes of keys, bodies and arguments | The first 16 bytes of BLAKE3, each with its own derivation context (section 11) | Not stated |
| 21 | Where does a reader find `boot`? The nonce needs it, and no header carries it | Beside `owner_epoch` in the envelope: `EngineBatch` gets a `boot: u64`. This is one more change to ask InfinityDB for. The alternative is a field in the shard header | ADR-0004 D7 puts `boot` in the nonce. D1 and D2 give it no place |

**Still open, and not answered here:**

- **Where the table of label numbers per tenant is stored.** `taint` holds numbers. Replay needs the names.
- **The slice machine has eight states** in ADR-0003 (with Attempt). `DESIGN.md` and the M0 milestone still say seven. The code follows the ADR.
- **`owner_epoch` is a `u64`** in the batch, and 3 bytes in the apid and in the effect key. No rule covers an epoch above 2^24.
- **Prefix segments** are stored "once per tenant" in ADR-0004 and "per session" in ADR-0007. `Ref` cannot point into another shard.

## 11. Derived hashes

Implemented in `ember-types/src/keys.rs`. Each is the first 16 bytes of `BLAKE3 derive_key(context, input)`. Except for the effect key, the input is each part with its length before it as a `u64`.

| Hash | Context | Input |
|---|---|---|
| `Create.key`, `Msg.msg_id` of a client request | `ember idempotency key v1` | The `Idempotency-Key` |
| `body_hash` | `ember body hash v1` | The request's body |
| `args_hash` | `ember args hash v1` | The tool's name, then its arguments |
| `Create.key` of a spawned child | `ember child create key v1` | The child's apid |
| `Msg.msg_id` of a child's exit | `ember child exit message v1` | The child's apid |
| `Msg.msg_id` of a timer firing | none | The timer's id in the low 8 bytes, then zeros |
| `Msg.msg_id` of an effect's wake-up | none | The effect key |

**The effect key** is ADR-0008 D4's, with the byte order **decided here**:

```
key = BLAKE3 derive_key("ember effect key v1",
        apid(12) ‖ owner_epoch(3) ‖ turn_sseq(8) ‖ call_index(2) ‖ args_hash(16))[..16]
```

The apid is in its binary form. The integers are little-endian, and the epoch is its low three bytes. A test pins one value.

**A timer's id** is given by the kernel: `turn_aseq << 16 | call_index`. So an aproc never uses an id twice, and a firing can be deduplicated by it.

