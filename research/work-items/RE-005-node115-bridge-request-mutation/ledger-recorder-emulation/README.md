# RE-005: interpreted record path of the ledger collector 0x51fb310 and recorder 0x51ca4e0

- Component ID: bridge, withdrawals (#3917). The recording instantiation
  `0x54f2840` of the finalized-withdrawal action body calls slot `0x64ebc18`
  = `0x51fb310` with RDI = state `+0x7c0`. This packet interprets that
  collector and its recorder `0x51ca4e0` on the withdraw update that
  `0x54f2840` builds. It asks where each lane is stored and what the word
  at `self+0x798` (state `+0xf58`) and the byte at `self+0xb68` (state
  `+0x1328`) select. `RecordingLedger` in
  `src/bridge/src/finalized_withdrawal.rs` models the path and is compared
  with every row.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: packet added in `bb5875348`. The
  repository base of this run is in `offline.log`. There is no upstream
  source. The Rust model and test are independently authored.
- Claim status: the rows are observations of target instructions
  interpreted by `tools/x86_115.py` under the stubs listed below. The stub
  contracts are assumptions. Field names come from the key literals of the
  two line serializers. Naming `0x1629690` a wall clock follows
  `RE-001-node115-foundation-utc-time`. Naming `0x4e3c5a0`/`0x4e3be20`
  line writers follows `RE-012-node115-abci-latency-record`.
- Scope included and excluded: included are the complete FDEs of
  `0x51fb310` (`0x51fb310..0x51fb49a`, 87 instructions) and `0x51ca4e0`
  (`0x51ca4e0..0x51ca7c4`, 174 instructions). Also interpreted as target
  bytes are the record drop `0x51c15a0`, the delta drop `0x51c1890` and the
  chrono helpers `0x15ed960`, `0x162a9a0` and `0x16290d0`. Excluded are the
  bodies of the line writers and serializers (only their call chains and
  key literals are checked), the wall clock, `Vec` growth `0x5962a80`,
  unwinding, and the serializer of the `inner`/`events` lane.

Prior work. The vaults lane (c3) has no packet that decodes `0x51fb310`.
`RE-010-node115-vault-move-core-callers` (2b989d866) binds the vault body
that also calls it and leaves "what `0x51fb310` records" open.
`RE-010-claim-rewards-path-115` (fef61cf8a) describes the discard on
`[+0x798]` = `i64::MIN` and a vector mode that appends 0xf8 bytes. It says
"two other sink modes ... are not fully characterized". This packet
characterizes all three modes. `RE-004` (aa01aaf93) keeps `0x51fb310` as an
unmodelled boundary.

## Harness (assumptions, stated once)

- Arguments: the seven decision rows of `0x54f2840` in
  `../finalized-withdrawal-emulation/oracle.tsv` give RSI (users vector
  header: capacity 1, pointer, length 1), RDX (the 12 time bytes), RCX
  (the 32-byte hash) and R8 (the 0xb0-byte delta). Only delta bytes 0..32
  are written. Bytes 32..0xb0 stay 0xa5, as in that oracle.
- Recorder state: RDI = state `+0x7c0`. The 0xb0 bytes at `+0x798` hold a
  filler, and their first word is set per row. The mode words are at
  `+0x848/+0x850/+0x858`. The u64 at `+0xb50` is `0x0123456789abcdef`, the
  12 bytes at `+0xb58` hold a chrono `NaiveDateTime` (date word 0 means
  `None`), and the byte at `+0xb68` is varied.
- Stubs: slot `0x64e0990` (`0x1629690`) returns the next of two synthetic
  clocks. Slot `0x64ebbd8` (`0x5962a80`) must receive `self+0x848`. It
  grows the vector as std `RawVec` does (max(2*cap, cap+1, 4)) and copies
  the old records. The writers `0x4e3c5a0` and `0x4e3be20` record their
  arguments. Dealloc `0x64df4a0` and the GLOB_DAT memcpy slot `0x64df508`
  are recording stubs.
- `0x15ed960` executes `shld rdi, rax, cl` at `0x15eda7e`, which the shared
  decoder lacks. As in `RE-008-node115-advance-round-emulation`, only that
  form is decoded locally, and `records.json` lists the site.

## Evidence (observations)

`verify.py` checks 11 FDE extents and 8 RELATIVE slots. It also checks the
memcpy GLOB_DAT relocation, f64 0.1 at `0x4593e0` and the 12-byte constant
at `0x4679d0` (262142-12-31 23:59:59.999999999, chrono's maximum). It then
derives `oracle.tsv`: 140 rows, the 7 delta rows times 20 recorder states,
with 0 halts. No row writes any recorder-state byte except the three
vector words. It also derives `clock_sweep.tsv` (653 rows, described after
the clock rows below).

Collector `0x51fb310` (RDI self, RSI users, RDX time, RCX hash, R8 delta):

| `[self+0x798]` | Native behaviour |
|---|---|
| `0x8000000000000000` (`0x51fb369`, `jno`) | No clock read and no recorder call. It frees the users (dealloc size `cap*20`, edx 0) and runs the delta drop `0x51c1890`, which releases nothing for the withdraw delta. The update is discarded. |
| any other value, including `0x8000000000000001` | It reads the clock once (`0x51fb3ae`) and builds the 0xf8-byte record at `rsp+0x1c0`. It calls `0x51ca4e0`(RDI `self+0x798`, ESI = byte `self+0xb68`, RDX = &clock, RCX = &record, R8 = a copy of `self+0xb50..+0xb68`). |

Record lanes (observed in every writer and vector row):

| Offset | Lane | Source | Key in `0x51cb290` |
|---|---|---|---|
| `+0x00` | users vector header (capacity, pointer, length) | RSI, moved | `inner` (`+0`, with the delta) |
| `+0x18` | delta, 0xb0 bytes | R8, copied by memcpy | part of `inner` |
| `+0xc8` | hash, 32 bytes | RCX | `hash` |
| `+0xe8` | time, 12 bytes | RDX | `time` |
| `+0xf4` | 4 bytes, never written | n/a | n/a |

Recorder `0x51ca4e0` selects on the word at `self+0x848` (recorder
`+0xb0`). It computes `rcx = 1` when that word is non-negative and
`rcx = word ^ 2^63` otherwise:

| `[self+0x848]` | Mode | Native behaviour |
|---|---|---|
| `0x8000000000000000` | event line | `0x4e3c5a0`(`self+0x798`, &clock 1, &record), then the record drop `0x51c15a0`. The drop frees the users (0x14) and runs the delta drop. |
| a capacity `0..` (pointer `+0x850`, length `+0x858`) | buffer | When length == capacity it calls the grow slot with `self+0x848`. It then copies the record to `pointer + 0xf8*length` and increments the length (`0x51ca541..0x51ca566`). Nothing is freed and earlier records are unchanged. |
| `0x8000000000000002` | block line | If the date word at `self+0xb58` is 0, the record drop only runs. Otherwise it reads the clock a second time, and `local_time` is that reading. When the byte at `self+0xb68` is nonzero (`testb` at `0x51ca5a3`: 1 and 0x80 alike), it adds `0x15ed960`(0.1), carrying into the date through `0x162a9a0` and `0x16290d0`. On overflow it uses the constant at `0x4679d0`. It then calls `0x4e3be20`(`self+0x798`, &local_time, &line) and the record drop. |

The block line is 0x118 bytes on the recorder stack: the record at
`+0x00`, the u64 from `self+0xb50` at `+0xf8`, `local_time` at `+0x100`
and the 12 bytes from `self+0xb58` at `+0x10c`. `0x51ce1a0` (reached
through `0x50e1d60`) writes the keys in this order: `local_time` (`+0x100`),
`block_time` (`+0x10c`), `block_number` (`+0xf8`), `events` (`+0`). The
event line serializer `0x51cb290` (through `0x50e24f0`) writes `time`
(`+0xe8`), `hash` (`+0xc8`) and `inner` (`+0`). `verify.py` checks each key
literal, its EDX length and its RCX field offset.

Clock rows (clock 2 = 2026-12-17 06:30:15.987654321 unless noted). The
leap-second readings come from the stub. Whether `0x1629690` can return
one is not checked here:

| State | `local_time` |
|---|---|
| `block_line`, byte 0 | clock 2 unchanged |
| `block_line_shift`, byte 1 or 0x80 | 06:30:16.087654321 |
| clock 2 = 2026-12-31 23:59:59.95 | 2027-01-01 00:00:00.05 (date word `0x00fd601b`) |
| clock 2 = 2028-02-28 23:59:59.999999999 | 2028-02-29 00:00:00.099999999 (ordinal 60) |
| clock 2 = 2028-12-30 23:59:59.95 (ordinal 365) | 2028-12-31 00:00:00.05 (ordinal 366, flags kept) |
| clock 2 = 2026-12-31 23:59:59 + 1.5e9 ns (leap second) | 23:59:59 + 1.6e9 ns, same date: it stays in the leap second |
| clock 2 = 2026-12-31 23:59:59 + 1.95e9 ns (leap second) | 2027-01-01 00:00:00.05: it leaves the leap second |
| clock 2 = 262142-12-31 23:59:59.95 | the maximum at `0x4679d0` |

The byte at `self+0xb68` acts only there. `verify.py` requires the output
columns of `event_line_shift` and `buffer_room_shift` to equal those of
their byte-0 counterparts, and `block_line_shift_0x80` to equal
`block_line_shift`.

Clock sweep (`clock_sweep.tsv`, added as a review fix). The 8 rows above
did not pin the shift's boundaries. Each has a clock-2 sub-second of 0.95 s
or more, or a leap second, and only one year rollover. Seven one-token
mutants of `shifted_local_time` passed the test. The sweep reruns the
`decide` row in the `block_line_shift` state, with clock 2 replaced by 653
readings, through the same interpreted collector, recorder and chrono
helpers. `verify.py` requires every sweep row to match the base row except
`local_time`: the same two clock reads, event sequence, block number, block
time and record lanes. The readings are:
- `subsec`: 136 rows. The dates are 2026-07-01 (ordinal 182) and
  2026-12-31, at 06:30:15, 06:30:59, 23:59:58 and 23:59:59. There are 17
  sub-seconds: 0, 1, 0.123456789, 0.5, 0.899999999, 0.9, 0.900000001,
  0.987654321, 0.999999999, 1.0, 1.000000001, 1.5, 1.899999999, 1.9,
  1.900000001, 1.95 and 1.999999999 (in 1e9 ns).
- `year_class`: 497 rows. These are the last day of every year 2000..2399,
  plus day 365 of each of the 97 leap years, at 23:59:59.95. Together they
  cover all 400 year classes that chrono's flag table distinguishes.
- `limit`: 20 rows. They are years 1, 0, -1, -100, -101, -400, -401, 1699,
  1899 and 1999, the last day of 262141, the last two days of 262142 at
  several sub-seconds, and -262143.

Native results (observations): 0.9e9 carries into the next second, while
0.899999999 gives 0.999999999. Exactly 1e9 is a leap second and gives
1.1e9 in the same second. 1.899999999e9 gives 1.999999999e9. 1.9e9 and
above leave the leap second: 2026-12-31 23:59:59 + 1.9e9 gives
`1b60fd000000000000000000`, 2027-01-01 00:00:00. 2099-12-31 gives 2100
with common-year flags (`1b800601…`). 2100-12-31 (day 365, common) gives
2101 (`1ca00601…`). 2028 day 365 gives day 366, and day 366 gives 2029.
262141-12-31 gives 262142-01-01 (word `0x7fffc01e`). 262142-12-31 at
23:59:59.95, or with 1.95e9 ns, saturates to `0x4679d0`. At 1.5e9 ns it
stays at 23:59:59 + 1.6e9 ns. The 400 flag bytes of chrono's
`YEAR_TO_FLAGS` at `0x46be3b` are read by `0x16290d0` at `0x1629270`.
`verify.py` checks that they equal the flags `date_word` computes for
1 January of each class: 303 common years and 97 leap years.

Sweep byte controls. Each patches the binary and must change the sweep:

| Control | Patch | Sweep rows changed |
|---|---|---|
| leap-second test `cmp esi, 1e9+1` | `0x162a9cb` 0x00 to 0x01 | 8 (first: 06:30:15 + 1e9) |
| leave bound `setl` to `setle` | `0x162a9e9` 0x9c to 0x9e | 8 (first: + 1.9e9) |
| carry bound `cmp esi, 1e9` | `0x162aa27/8` 0xff,0xc9 to 0x00,0xca | 16 (first: 0.9e9) |
| carry `jbe` to `jb` | `0x162aa2b` 0x76 to 0x72 | 8 (first: 0.899999999) |
| day-366 flag from bit 2 | `0x16290f4` 0x1c to 0x1d | 143 |
| last year 262141 | `0x162925b` 0x01 to 0x02 | 1 (262141-12-31) |
| `YEAR_TO_FLAGS[100]` marked leap | data `0x46be9f` 0x0b to 0x03 | 2 (1699 and 2099 rollovers) |

Byte controls (each patch must change the oracle):

| Control | Patch | Rows changed |
|---|---|---|
| collector `jno` to `jo` | `0x51fb370` 0x71 to 0x70 | 140 |
| shift byte from `+0xb69` | `0x51fb3a1` 0x68 to 0x69 | 7 |
| time read from `+4` | `0x51fb3c8` 0x00 to 0x04 | 119 |
| event-line `je` to `jne` | `0x51ca517` 0x74 to 0x75 | 126 |
| buffer compared with 2 | `0x51ca51c` 0x01 to 0x02 | 105 |
| record stride 0xf0 | `0x51ca544` 0xf8 to 0xf0 | 28 |
| block time from `+0xc` | `0x51ca585` 0x08 to 0x0c | 7 |
| shift `je` to `jne` | `0x51ca5a7` 0x84 to 0x85 | 63 |
| block number to `+0xf0` | `0x51ca746` 0x28 to 0x20 | 63 |

## Reproduce

From the repository root. This needs Python 3 (standard library only, plus
`tools/x86_115.py`) and Rust 1.95.0. The node binary is read as bytes and never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --test ledger_recorder_emulated
cargo test --offline --locked --release --manifest-path src/bridge/Cargo.toml --test ledger_recorder_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-recorder-emulation && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv`, `clock_sweep.tsv`
and `records.json`. `verify.py` takes about 40 s.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS with 9/9 byte controls and 7/7 sweep
  controls. The oracle test passes in debug and release. The oracle test
  alone kills 22/22 Rust mutants. Before the sweep, 7 of them survived:
  B1-B5 and M1-M4 of the round-1 review. See `offline.log`.
- Proof of change: the packet (added in `bb5875348`, extended in
  `17950ed71` with the day-366 and leap-second rows, and here with the
  clock sweep), `RecordingLedger` and
  `src/bridge/tests/ledger_recorder_emulated.rs`.
- Runtime logs: static interpretation only. There was no captured
  execution, networking, keys or datasets.

## Implementation and comparison

`RecordingLedger` sits beside `DiscardLedger` (`0x3fbb2a0`) in
`src/bridge/src/finalized_withdrawal.rs`. It implements `LedgerSink` with
the following state:
- `recorder: Option<LedgerRecorder<W>>` (state `+0xf58`)
- `block_number` (`+0x1310`)
- `block_time: Option<Clock>` (`+0x1318`)
- `shift` (`+0x1328`)
- a clock closure

`RecorderMode` has three variants: `EventLine`, `Buffer(Vec<LedgerRecord>)`
and `BlockLine`. `LineWriter` stands for the two writers. `LedgerRecord`
holds the users, delta, hash and time lanes. `BlockLine` adds
`block_number`, `local_time` and `block_time`. The 0.1 s shift follows the
chrono steps that `0x162a9a0` and `0x16290d0` execute: the leap-second
branch, the carry, day 366, the year rollover with new flags, and
saturation to `CLOCK_MAX`.

`src/bridge/tests/ledger_recorder_emulated.rs` includes `oracle.tsv`. For
each row it first checks that the sink arguments equal the `0x54f2840`
decision row in `finalized-withdrawal-emulation/oracle.tsv`. It then runs
the model on the same state and clocks, and renders the outcome in the
oracle's output columns:
- the clock reads
- the event line, with the index of the clock reading it received
- the block line
- the appended record, whether the vector grew, and whether earlier
  records were kept
- the users release and the drops

Results:
- 140/140 rows are equal.
- A second test checks the 8 shifted `local_time` rows and all 653 sweep
  rows. Each sweep row's whole block line must equal the base row's line
  with the native `local_time`.
- A composed test runs `vote_eth_finalized_withdrawal` on the `decide` row
  of `0x54f2840` with an event-line `RecordingLedger`. The writer receives
  exactly the oracle's sink lanes.
- `rust_mutants.py` applies 22 mutants and runs only this test. All 22 are
  killed. The 8 boundary mutants added in the review fix each name the
  native instruction or table their boundary corresponds to, and only the
  sweep kills 7 of them.

## Results and limitations

The metrics:
- 140/140 rows derived with 0 halts
- 20/20 recorder states
- 7/7 delta rows
- 7/7 serializer keys bound to their field offsets
- 9/9 byte controls detected
- 653/653 sweep rows derived on the base path, 7/7 sweep controls detected
- 400/400 `YEAR_TO_FLAGS` bytes equal to the modelled flags
- 1 local decode (`0x15eda7e`)
- 140/140 rows and 653/653 sweep rows match `RecordingLedger`
- 22/22 Rust mutants killed

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. These remain open:
- the line writers' file handling and the JSON shape of `inner`/`events`
- the clock itself, and whether it can return a leap second (the sweep's
  leap-second readings come from the stub)
- what writes the recorder state at state `+0xf58..+0x1329`, and which
  configuration chooses each mode
- whether the buffered records are drained elsewhere

No progress gate is requested. Next question: which code fills state
`+0xf58` (writer and mode), `+0x1310` (block number) and `+0x1318` (block
time) for the "node handle client blocks" thread, and who drains the buffer
mode?
