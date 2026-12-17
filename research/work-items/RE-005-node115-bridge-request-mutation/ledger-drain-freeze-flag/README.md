# RE-005: the drain flag of 0x5486720 is the freeze block, and where the drain's state pointer comes from

- Component ID: bridge, withdrawals (#3917). The end-of-block drain
  `0x51fd0d0` writes the buffered withdraw `LedgerUpdate` records
  (`../ledger-recorder-drain/`). Its RDI is `rbp+0x7c0` in `0x5486720`, and
  the constructor `0x51cf360` builds that `self` (`../ledger-recorder-constructor/`).
  Two questions stayed open: what the drain's EDX flag means (box
  `+0x1c58`/`+0x1c60` against `+0x28`), and whether `rbp` is the box that
  `0x548ce30` builds around the constructor's result.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the repository base is in
  `offline.log`. There is no upstream source. `freeze_block` and
  `FREEZE_HEIGHT_ASSERTION` are independently authored.
- Claim status: the rows are observations of target instructions
  interpreted by `tools/x86_115.py` under the stubs below. Pinned bytes, FDE
  extents, slots, relocation symbols and the direct-call census are
  observations, checked by `verify.py`. The RIP, stack-slot and register
  censuses come from `census.py` (numpy and capstone). `verify.py` does not
  re-run them, and their output is in `offline.log`. "Box", "S", "freeze
  block", "frozen byte", the lock and closure readings and the `OpenOptions`
  reading are inferred labels. The name "freeze height" comes from the
  assertion text. RE-008-abci-box-layouts-115 shows that the freeze setter
  `0x54c9b80` writes `+0x1c58`/`+0x1c60`.
- Scope included: the window `0x5488d7f..0x5488ed4` of `0x5486720` and its
  panic path `0x5489204..0x548921d`, interpreted. The static path of the
  state pointer from `0x5a6bfb0` to `0x5486720` is pinned, as are the four
  references to the byte `0x64ffe51` and the constants and relocations of
  the drain's sync helpers. Scope excluded: the rest of `0x5486720`, the
  helpers `0x5afa1f0`/`0x5afa030`, the collector `0x51fa7a0`, the drain body
  (see `../ledger-recorder-drain/`) and the log sink beyond its pinned test.
  Also excluded are the bodies of `0x14c3950`, `0x1533e80` and `0x14c4d00`,
  and the moves of S from `0x5a6bfb0` into the object that `0x4fcb590`
  locks (`0x567bd50`, `0x567bc40`, `0x567bb70` and the Arc).

## Harness (assumptions, stated once)

- Entry at `0x5488d7f` with a 69-word frame. `[rsp+8]` is the box. The other
  words are `0x5151000000000000 + index`, and RSP is 16-byte aligned.
- The box is 0x4e38 bytes of 0x5b, with the height at `+0x28`, a u64 tag at
  `+0x1c58`, the freeze height at `+0x1c60` and 12 time bytes at `+0x60`.
- The 8 `.bss` bytes at `0x64ffe50` are writable and start at 0.
- Recording stubs: `0x5afa1f0` and `0x5afa030` (rel32), the collector
  `0x51fa7a0`, the drain (slot `0x64ebc78` = `0x51fd0d0`) and the panic
  entry (slot `0x64df730` = `0x1680e60`, which takes the message pointer,
  its length and a Location). The run stops at `0x5488ed4`.
- Grid: tags 0, 1, 2 × heights 0, 1, 0x1234, 2^64-1 × freeze heights {0,
  h-1, h, h+1, 2^64-1}, giving 45 rows. Then tags 0, 1, 2 × five (height,
  freeze) pairs across 2^32: (2^32, 2^32-1), (2^32+5, 5), (5, 2^32+5),
  (2^32-1, 2^32) and (2^32+5, 2^32+5), giving 15 rows and 60 in all. In the
  first four pairs, the low dwords order differently from the full values.
  The 45 grid rows contain no such pair (see "Correction after review").

## Evidence (observations)

The flag, in the 60 rows (`oracle.tsv`):

| Tag dword at `+0x1c58` | Freeze height vs `+0x28` (u64) | Outcome | Drain EDX | Byte `0x64ffe51` |
|---|---|---|---|---|
| not 1 (tags 0 and 2) | any | drain called | 0 | 0 |
| 1 | below | panic, no drain | - | 0 |
| 1 | equal | drain called | 1 | 1 |
| 1 | above | drain called | 0 | 0 |

The comparison is 64-bit. `0x5488e82` is `48 8b 45 28` (`mov rax,
[rbp+0x28]`) and `0x5488e86` is `48 39 85 60 1c 00 00` (`cmp [rbp+0x1c60],
rax`). Then `jb 0x5489204` panics and `sete al` gives the flag. The tag
test (`cmp dword`, `0x5488e79`) reads only the low dword. The tag-1 rows
across 2^32 follow the full values. (2^32, 2^32-1) and (2^32+5, 5) panic,
(5, 2^32+5) and (2^32-1, 2^32) give EDX 0, and (2^32+5, 2^32+5) gives EDX 1
and sets the byte. After the drain, `0x5488eb1..0x5488ecb` repeats the tag
test and the same 64-bit load and compare (`0x5488eba`, `0x5488ebe`), with
`jb` to the same panic block (`0x5488ec5`). Only equality reaches the store
at `0x5488ecd`. The stubbed drain does not write the box, so in every row the
re-check repeats the first decision.

The panic is "assertion failed: freeze_height >= self.locus.context.height()"
(`0x929b14`, length 0x3e) at `l1/src/exchange/exchange.rs:607:17`
(Location `0x64aa278`). Counts: 7 panics, 5 rows with EDX 1, 48 with EDX 0.
In every row, including the panics, the collector runs first with RDI = box
`+0x7c0`, RSI pointing at (3, `0x8000000000000002`), RDX = box `+0x90`, RCX =
`[rsp+0x1b0]` and R8 = `[rsp+0x1a8]`. The drain gets RDI = box `+0x7c0` and
the 12 bytes at box `+0x60`. The 16 bytes at `[rsp+0x210]` are stored to box
`+0`. The helpers get box `+0x4908` / `+0x49c0`, box `+0x4a78` and the same 12
bytes.

The frozen byte. `census.py` finds four RIP references to `0x64ffe51` and
none to `0x64ffe50`, which code reaches through GOT slot `0x64e0f88`. The
log sink `0x150b310` reads it at `0x150b3f1` only when byte `+0x14` of its
first argument is set (`0x150b374`, `0x150b3ec`), and nonzero branches to
`0x150b91b`. Stores of 1 are at `0x5488ecd` (here, after the drain and
the re-check, only for EDX 1), `0x548bfc2` (in `0x54897e0`) and `0x2c74447`
(in `0x2c71eb0`).

The state pointer's path. These are pinned bytes, plus the direct-call
census of every `e8` in `.text`. No RELATIVE slot targets the five callees.
1. `0x5a6bfb0` calls `0x548ce30` at `0x5a6c0aa`, its only caller. It keeps
   the returned box in r14. It reads `[box+0x28]` into an Arc (1, 1,
   height) and stores the box at `rsp+0x1690`. That is `+0x450` of a
   0x470-byte value S at `rsp+0x1240` (0x450 bytes copied in at
   `0x5a6c132`). It passes S to the layout-B step `0x5a08720`
   (`0x5a6c16a`). Later it copies 0x470 bytes (`0x5a6c1cc`) and returns an
   Arc of 0xb38 bytes (`0x5a6c2ec`).
2. `0x4fcb590` takes r14 = `[rsi+0x20]` and reads byte `[r14+0xb20]`. It
   runs `lock cmpxchg [r14+0x6a8], 8` from 0 and stores `r14+0x6b0` at
   closure `+0x20`. Then it calls `0x56186c0` (`0x4fcb795`, the only caller).
3. `0x56186c0` calls `0x5a06600` (`0x5618710`, the only caller) with RSI =
   closure `+0x20`.
4. `0x5a06600` sets r15 = RSI and reads `[r15+0x450]` at `+0x1c58`,
   `+0x1c60`, `+0x28` and `+0x170a`. It stores `r15+0x450` at `[rsp+0x18]`
   (`0x5a0672e`) and reloads it as RSI for `0x5486720` (`0x5a06db6`, the
   only caller). `census.py`: that store is the only write to the slot, and
   the only other access to its address is a cleanup-path `lea` at
   `0x5a07e8c`. r15 is not written between `0x5a06617` and `0x5a06733`.
5. `0x5486720` loads r12 = `[rsi]` (`0x548673b`) and stores it at `[rsp+8]`
   (`0x5486900`, the only write there, with no `lea` of the slot). It
   reloads it as rbp (`0x5488d7f`) and passes `rbp+0x7c0` to the collector
   and the drain. r12 is not written between `0x548673e` and `0x5486905`,
   and rbp is not written between `0x5488d84` and `0x5488eab`.

So the drain's `self` is `[S+0x450]+0x7c0`, where S lives at `+0x6b0` behind
the lock word at `+0x6a8`. The sizes agree with the S of `0x5a6bfb0`: S ends
at `0x6b0+0x470 = 0xb20`, where `0x4fcb590` reads a byte, and `0xb38 - 0x10 =
0xb28`. RE-008-output-setter-consumers-115 shows that `0x548ce30` copies the
constructor's 0xb70-byte result to box `+0x7c0`. The two ends meet if the
object that `0x4fcb590` locks is the one `0x5a6bfb0` returns. That link is
not traced.

The drain's sync helpers (pinned, not interpreted). The drain calls them
when the flag is set (`../ledger-recorder-drain/`). `0x14c3950` builds a
16-byte record: the qword `0x1b600000000`, then bytes at `+0xa` and `+0xc`
set to 1. On success it allocates 0x4000 bytes. `0x1533e80` loads
`write@GLIBC_2.2.5` and `__errno_location` from GLOB_DAT slots `0x64dffc0`
and `0x64dffc8` and calls `write` in a loop. Reading the record as std
`OpenOptions` (mode 0o666, append, create), the flag lazily opens the
writer's file with a 16 KiB `BufWriter` and writes its buffer out. This is an
inference.

Byte controls (each patch must change the oracle; the last column counts
the changed rows among the 15 across 2^32):

| Control | Patch | Rows changed (of 60) | Across 2^32 |
|---|---|---|---|
| tag compared with 0 | `0x5488e7f` 0x01 to 0x00 | 24 | 6 |
| `jb` to `jbe` | `0x5488e8e` 0x82 to 0x86 | 5 | 1 |
| `sete` to `setne` | `0x5488e94` 0x94 to 0x95 | 13 | 3 |
| frozen store 2 | `0x5488ed3` 0x01 to 0x02 | 5 | 1 |
| last `jne` to `je` | `0x5488ecb` 0x75 to 0x74 | 13 | 3 |
| drain self `+0x7c8` | `0x5488e14` 0xc0 to 0xc8 | 60 | 15 |
| time from `+0x68` | `0x5488d90` 0x60 to 0x68 | 60 | 15 |
| assertion length 0x3d | `0x548920c` 0x3e to 0x3d | 7 | 2 |
| state from `[rsp+0x10]` | `0x5488d83` 0x08 to 0x10 | 60 (halts) | 15 |
| 32-bit load and compare | `0x5488e82`, `0x5488e86` REX 0x48 to 0x40 | 4 | 4 |
| 32-bit re-check | `0x5488eba`, `0x5488ebe` REX 0x48 to 0x40 | 2 | 2 |

The two REX controls change no grid row. Their changed rows are in
`records.json` (`width_control_rows`). With the first pair cleared, the
drain gets EDX 0, 1 and 1 for (2^32, 2^32-1), (2^32+5, 5) and (5, 2^32+5),
and (2^32-1, 2^32) panics before the drain. The intact re-check still
panics after the drain for the first two pairs. With the second pair
cleared, (5, 2^32+5) sets the frozen byte after EDX 0, and (2^32-1, 2^32)
panics after the drain.

## Reproduce

From the repository root. `verify.py` needs Python 3 (standard library and
`tools/x86_115.py`), the test needs Rust 1.95.0, and `census.py` also needs
numpy and capstone. The node binary is read as bytes and never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-drain-freeze-flag/verify.py
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-drain-freeze-flag/census.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --test ledger_drain_freeze_flag_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/ledger-drain-freeze-flag/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/ledger-drain-freeze-flag && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv` and `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS with 11/11 byte controls. The test passes
  in debug and release. `rust_mutants.py` kills 9/9 mutants. Against the
  45-row oracle the three low-dword mutants survived (6/9, captured before
  the fix). The sibling mutant scripts and verify scripts still pass. See
  `offline.log`.
- Proof of change: this packet, `freeze_block` and
  `FREEZE_HEIGHT_ASSERTION` in `src/bridge/src/finalized_withdrawal.rs`, and
  `src/bridge/tests/ledger_drain_freeze_flag_emulated.rs`.
- Runtime logs: static interpretation only. There was no captured
  execution, networking, keys or datasets.

## Implementation and comparison

`freeze_block(freeze_height, height)` returns the assertion text when the
freeze height is set and below the height. Otherwise it returns whether the
freeze height equals the height. `None` gives false. The test maps the tag
dword to `Option` the way `0x5488e79` reads it (1 is Some), and compares every
row's outcome, drain EDX and frozen byte. It also requires four tag-1 rows
whose low dwords order differently from the full values, so a regenerated
oracle cannot drop the rows that pin the u64 comparison. A second test
checks that the collector and the drain receive box `+0x7c0` in every row.
The doc comment of `drain_block` now names the flag. Its behaviour is
unchanged.

## Results and limitations

The metrics:
- 60/60 rows interpreted with 0 halts: 7 panics, 5 freeze blocks, 48 others
- 60/60 model rows equal, and 9/9 Rust mutants killed
- 11/11 byte controls detected
- 65 pinned instruction runs, 12 FDE extents, 3 slots, 2 GLOB_DAT symbols
- 4 path callees with one direct call site each, `0x5a08720` with two, and
  no RELATIVE slot targeting any of the five
- 4 RIP references to `0x64ffe51`, 3 of them stores of 1

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. These remain open:
- whether the object `0x4fcb590` locks is the Arc `0x5a6bfb0` returns:
  `0x567bd50`, `0x567bc40`, `0x567bb70` and the Arc's way to `[rsi+0x20]`
- the bodies of `0x14c3950`, `0x1533e80` and `0x14c4d00`, and the drain's
  sync for recorders other than ours
- what the log records with byte `+0x14` are, and the other two frozen-byte
  stores
- what the collector call with (3, `0x8000000000000002`) records

No progress gate is requested. Next question: does `0x567bd50` put S at
`+0x6b0` behind a zero word at `+0x6a8`, and does the Arc that `0x5a6bfb0`
returns become `[rsi+0x20]` of `0x4fcb590`?

## Correction after review

An evidence review of 4972dfc9a0 (the first version of this packet) found
that its rows and mutants did not pin the width of the comparison. That
version had only the 45 grid rows, and none of them has a (height, freeze)
pair whose low dwords order differently from the full values. So clearing
REX.W at `0x5488e82`/`0x5488e86` (a 32-bit load and compare) changed 0/45
rows. A `freeze_block` that compared `freeze as u32` with `height as u32`
passed the test. `PINNED` covered `0x5488e79`, `0x5488e8d` and
`0x5488e93`, but not the 64-bit load and compare. The re-check at
`0x5488eba`/`0x5488ebe` had the same gap. Both gaps were confirmed on the
target bytes before the fix. Each REX patch changes no grid row: in
`records.json`, each REX control's `controls` count equals its
`controls_rows_across_2_32` count. The three low-dword mutants survived
against the 45-row oracle and test (`offline.log`). The model was right and
is unchanged.

This revision adds the 15 rows across 2^32, pins both decision sequences
(eight more runs, 65 in all), adds the two REX controls and the three
low-dword mutants, and adds the four-row requirement to the test. The 45
original rows are unchanged and are still the first 45 rows of
`oracle.tsv`.
