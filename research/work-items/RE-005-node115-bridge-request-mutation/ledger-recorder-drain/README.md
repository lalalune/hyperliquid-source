# RE-005: the end-of-block drain 0x51fd0d0 of the ledger recorders, interpreted on buffered records

- Component ID: bridge, withdrawals (#3917). In buffer mode, the
  collector `0x51fb310` appends each update record to the vector at state
  `+0x1008` (`self+0x848`). The withdraw update from the finalized-withdrawal
  body `0x54f2840` is one such record. This packet answers three questions
  left open by `../ledger-recorder-emulation/`. Who drains that buffer, and
  what does the drain write? Who fills the recorder state at
  `+0x1310/+0x1318`? Which variant of the record's `inner` enum carries
  the users and the delta?
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the repository base is in
  `offline.log`. There is no upstream source. `drain_block`, `EventsLine`
  and the test are independently authored.
- Claim status: the rows are observations of target instructions
  interpreted by `tools/x86_115.py` under the stubs listed below. The stub
  contracts are assumptions. The variant and key names are the literals the
  serializers write. Calling `0x51fd0d0` "end of block" rests on its
  position in `0x5486720`, after both end_block calls. That ordering is
  inferred from call-site addresses. No path through `0x5486720` was
  enumerated.
- Scope included and excluded: included are the complete FDE of
  `0x51fd0d0` (`0x51fd0d0..0x51fe96d`), interpreted, and the record drop
  `0x5b1be90` with its delta drop `0x5b1c630`. Also included, as static
  facts, are the call site in `0x5486720`, the block-field stores in
  `0x5483f50`, the drained-line serializer chain and the `inner` serializer
  `0x51cbc40`. Excluded are the eight line writers' bodies and their file
  handling, and what the sync helpers `0x14c3950`, `0x1533e80` and
  `0x14c4d00` do. Also excluded are the other seven recorders' record
  types. The constructor `0x51cf360`, which writes the recorders and the
  shift byte (state `+0x1328`), is located and its final stores are
  pinned, but it was not interpreted.

## Harness (assumptions, stated once)

The harness is imported from `../ledger-recorder-emulation/verify.py`: its
constants, `delta_rows`, the local `shld` decode and `check_keys`.
- Fill: in the scenarios with mode `buffer`, the collector `0x51fb310` and
  the recorder `0x51ca4e0` run on the seven `0x54f2840` decision rows in file
  order, with their own users vectors. The buffer starts as (0, 8, 0). The
  grow stub follows std `RawVec` growth (max(2*cap, cap+1, 4)) and
  allocates from a bump arena, so seven records leave capacity 8.
- Drain: `0x51fd0d0` runs on the same memory with RDI = state `+0x7c0`
  (`self`). RSI is an unmapped address, and EDX is the flag. Every
  recorder other than ours has writer word `i64::MIN` (None) unless noted.
  The word at `self+0x9f0` is None and the tag at `self+0` is 3.
- Stubs: the clock (slot `0x64e0990`) returns CLOCK_A while filling and the
  scenario clock in the drain. The eight writers record their receiver,
  `local_time` and line. Dealloc, memcpy and the element drops of the other
  recorders are recording stubs. `0x14c3950` returns a token, `0x1533e80`
  returns its argument, and `0x14c4d00` records the token.

## Evidence (observations)

Call site (`verify.py` pins the bytes). `0x5486720` computes `r14 = rbp +
0x7c0` (`0x5488e11`) and copies 12 time bytes from `[r12]` to `rsp+0x220`.
It then calls slot `0x64ebc78` = `0x51fd0d0` at `0x5488eab` with RDI = r14,
RSI = `rsp+0x220` and EDX = flag. The flag is 1 only when the dword at
`[rbp+0x1c58]` is 1 and the u64 at `[rbp+0x1c60]` equals `[rbp+0x28]`. A
smaller value branches to `0x5489204` instead.
The same function calls end_block `0x5601e50` at `0x5486d62` and
`0x548726d`, `0x5589950` at `0x5487e3d`, and the collector `0x51fa7a0` at
`0x5488e5c`.

Who fills the block fields. A transient scan of all instruction-aligned
`.text` stores with these displacements (capstone, kept under `work/`, not
re-derived by `verify.py`) found that `0x5483f50` is the only member of the
recording family with non-stack stores to state `+0x1310..+0x1328`. The
shared decoder cannot decode 6 of the 24 members, so `verify.py` pins only
the store bytes. `0x5483f50` computes `[r13+0x28] + 1`, or `u64::MAX` if that wraps, and stores the
result back at `+0x28` and as `block_number` at `+0x1310` (`0x5484024`).
It copies the 12 bytes at `[r9]` to `block_time` at `+0x1318/+0x1320`
(`0x548402b..0x5484039`). Until the first such store, `block_time` is None,
and neither block lines nor drains happen.

Who constructs `self`. `0x51cf360` (FDE `0x51cf360..0x51d0f70`) has no
rel32 caller and is reached only through slot `0x64e7428`. Two calls read
that slot: `0x2aec025` in `0x2aeaef0` and `0x2cb7645` in `0x2cb6500`.
Both pass RDI = `rbx+0xb30` and RSI = a 0x28-byte copy of `[r13]`, then
test the dword at `[rbx+0xb30]` (`cmp $2; jae`). The function returns
`r15` (`0x51d0aa5`), the base of these stores:
- 0x640 bytes, the eight 0xc8-byte recorders, from `rsp+0x620` to
  `r15+0x3b0` (`0x51d09a0`)
- 0x398 bytes from `rsp+0x288` to `r15+0`
- 0xf0 bytes from `rsp+0x40` to `r15+0x9f0` (`0x51d0a61`)
- date word 0 at `r15+0xb58`, so block time is None (`0x51d0a75`)
- the shift byte `r15+0xb68 = (rbx != rbp)` (`0x51d0a83`), with `rbx =
  [rsp+0xf40]` (`0x51d0998`)

When the two registers differ and `rbx` is not 0, it frees `[rsp+0xf48]`
with size `rbx`. The copies go through `call *r14` with (destination,
source, size) arguments. Reading them as memcpy, and reading `r15` as the
caller's RDI, is inference. The offsets match the drain's `self` layout
(recorders, the `+0x9f0` Option, block time, shift byte), and nothing
else is known to write them. The body also loads the 8-byte immediates
"node_tra" (`0x51cf5a7`), "node_fil" (`0x51cf846`) and "misc_eve"
(`0x51d0137`).

The drain visits eight recorders. Each is a 0xb0-byte writer followed by
a mode word, at a 0xc8-byte stride from `self+0x3b0`. For each one it
skips a None writer word, then skips a negative (non-buffer) mode word.
Otherwise it takes the vector and leaves (0, 8, 0). It reads the clock
once, shifts it by 0.1 s if the byte at `self+0xb68` is set, and calls the
writer with a line: `events` (the taken vector) at +0, `block_number` at
+0x18, `local_time` at +0x20 and `block_time` at +0x2c. Then it drops the
elements and frees the vector. The shifted values equal the recorder's:
`verify.py` checks them against the recorder oracle and its clock sweep.
With the flag set, ours is then synced when its word at writer +0x48 is
not None: `0x14c3950`(writer +0x48), then `0x1533e80`, then `0x14c4d00`.
This was interpreted for ours only.

| Recorder (`self+`) | Writer | Element size (from the dealloc) |
|---|---|---|
| `0x3b0` | `0x4e3cf00` | 0xe8 |
| `0x478` | `0x4e3ad40` | 0x140 |
| `0x540` | `0x4e3a3e0` | 0x58 |
| `0x608` | `0x4e3d0e0` | 0xa8 |
| `0x6d0` | `0x4e398a0` | 0x128 |
| `0x798` (state `+0xf58`, ours) | `0x4e3d4a0` | 0xf8, dropped by `0x5b1be90` |
| `0x860` | `0x4e3c3c0` | 0xc8 |
| `0x928` | `0x4e39c60` | 0x130 |

Scenario rows (`oracle.tsv`):
- `drained`: one clock read. `0x4e3d4a0` receives `self+0x798` and a line
  with all 7 buffered records in collector order (`events=7`, capacity 8).
  Their lanes equal the seven `0x54f2840` sink arguments. The vector is
  then (0, dangling, 0). `0x5b1be90` runs 7 times, and each run frees that
  record's users (0x14). The buffer is freed with size `8*0xf8 = 0x7c0`.
- `drained_shift`, `_midnight`, `_max`: `local_time` is the clock plus
  0.1 s, rolling to 2027-01-01 00:00:00.05 or saturating at `0x4679d0`. The
  values are the ones the recorder packet's sweep gives.
- `drained_flag`: the same as `drained`. `drained_flag_sync` adds only
  `0x14c3950(self+0x7e0)` and `0x14c4d00`.
- `no_block_time` (date word 0, flag 1): nothing at all, with no clock read
  and no sync. The 7 records stay buffered.
- `recorder_none`, `event_line_mode`, `block_line_mode`: skipped. A filled
  buffer stays as it is.
- `empty_buffer`: a line with `events=0` is still written. There is no
  dealloc.
- `all_buffered`: eight clock reads and the eight writers in the order of
  the table. RSI is never dereferenced in any scenario.

Drained line keys: `0x4e3d4a0 -> 0x50e91b0 -> 0x51cd590` writes
`local_time` (+0x20), `block_time` (+0x2c), `block_number` (+0x18) and
`events` (+0). `verify.py` checks each key literal, its EDX length and its
RCX field offset. A census of references shows the same four key literals
in 16 serializers (`0x51cd440..0x51ce850`).

The record's `inner` enum. The serializer `0x51cbc40` (reached from the
event-line serializer `0x51cb290` through `0x50724d0`) reads the first
record word. A non-negative word gives index 3. Otherwise the index is
`word ^ 2^63`. Its 8-entry table at `0x91dd4c` leads to these variant names
and field keys:

| Index | Variant | Fields |
|---|---|---|
| 0 | `CDeposit` | `user`, `amount` |
| 1 | `Delegation` | `user`, `validator`, `is_undelegate` |
| 2 | `CWithdrawal` | `user`, `amount`, `is_finalized` |
| 3 | `LedgerUpdate` | `users`, `delta` |
| 4 | `ValidatorRewards` | `validator_to_reward` |
| 5 | `Funding` | `deltas` |
| 6 | `GossipPriorityAuctionRestart` | `slot_id`, `previous_winner`, ... |
| 7 | `CreateSubAccount` | `user`, `sub_account` |

The withdraw record is index 3, `LedgerUpdate { users, delta }`. The record
drop `0x51c15a0` bounds its table at 6 (`cmp rdx, 6; ja`) and handles index
7 in its default arm. `0x5b1be90` is the same 92-instruction sequence apart
from RIP-relative operands: the jump-table base, the same dealloc slot
`0x64df4a0`, and the delta drop `0x5b1c630` in place of `0x51c1890`.

Byte controls (each patch must change the oracle):

| Control | Patch | Rows changed |
|---|---|---|
| block-time test from `+0xb5c` | `0x51fd0e3` 0x58 to 0x5c | 1 |
| our writer word from `+0x7a0` | `0x51fdea3` 0x98 to 0xa0 | 1 |
| our mode `js` to `jns` | `0x51fdeb6` 0x88 to 0x89 | 10 |
| taken pointer 0x10 | `0x51fdeed` 0x08 to 0x10 | 8 |
| shift `je` to `jne` | `0x51fdf0b` 0x84 to 0x85 | 8 |
| receiver `self+0x7a0` | `0x51fe045` 0x98 to 0xa0 | 8 |
| block number over `local_time` | `0x51fe08a` 0x28 to 0x30 | 8 |
| drop stride 0xf0 | `0x51fe0b9` 0xf8 to 0xf0 | 6 |
| dealloc size 0xf0 | `0x51fe0dc` 0xf8 to 0xf0 | 6 |

## Reproduce

From the repository root. This needs Python 3 (standard library only, plus
`tools/x86_115.py`) and Rust 1.95.0. The node binary is read as bytes and
never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --test ledger_recorder_drain_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-drain && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv` and `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS with 9/9 byte controls. The drain test
  passes in debug and release. `rust_mutants.py` kills 8/8 drain mutants.
  The sibling mutant scripts still kill all of theirs after the model
  change. See `offline.log`.
- Proof of change: this packet, `RecordingLedger::drain_block`,
  `EventsLine` and `LineWriter::events_line` in
  `src/bridge/src/finalized_withdrawal.rs`, and
  `src/bridge/tests/ledger_recorder_drain_emulated.rs`.
- Runtime logs: static interpretation only. There was no captured
  execution, networking, keys or datasets.

## Implementation and comparison

`RecordingLedger::drain_block` models recorder `+0x798`'s step of the drain.
It returns without a block time, a recorder or a buffer. Otherwise it takes
the vector, reads the clock once, applies the shift through the same
`shifted_local_time` that the sweep pins, and hands `LineWriter::events_line`
an `EventsLine` with every record. The taken records drop afterwards. The
EDX sync calls are not modelled. `verify.py` shows the flag changes nothing
else.

`ledger_recorder_drain_emulated.rs` replays 11 of the 12 rows. Each fills
through `LedgerSink::record` in buffer mode where the row did, then drains.
The test renders the clock reads, the writer, the line, the vector left
behind, the drops and the releases in the oracle's terms, and 11/11 rows
match. `all_buffered` is excluded because it also drains the seven other
recorders, which the model does not cover. A second test checks that the
drained events equal the seven `0x54f2840` sink rows in order.

## Results and limitations

The metrics:
- 12/12 scenarios interpreted with 0 halts
- 8/8 recorder offsets, writers and element sizes observed
- 4/4 drained-line keys bound to their offsets
- 8/8 `inner` variant names bound to their table indices
- 17 pinned instruction sites, 5 call edges in `0x5486720`, and 2
  constructor calls through slot `0x64e7428`
- 9/9 byte controls detected
- 11/11 model rows equal
- 8/8 Rust mutants killed

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. These remain open:
- in `0x51cf360`: the value of `rbp` at `0x51d0a80` (paths set it from
  `[rsp+0xc68]` or to `i64::MIN`), so the condition behind the shift byte;
  which configuration selects each recorder's mode; and which writer gets
  which name
- how the struct built at `rbx+0xb30` reaches state `+0x7c0`
- what the sync helpers do, and what the flag condition
  `[rbp+0x1c58]`/`[rbp+0x1c60]` means
- the other seven recorders' record types and lines
- the writers' file handling

No progress gate is requested.
