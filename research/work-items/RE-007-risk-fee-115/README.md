# RE-007 #3916 · Perpetual sizing fee rate at 0x4487fa0

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and build inputs at `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All addresses are ELF VAs. This replaces one comparison of the same interval.

| Complete 525-byte function | Raw equal | Equal outside linker fields |
| --- | ---: | ---: |
| [Prior Rust](../RE-007-i3916-resting-fee-rate/) | 468 | 466/473 |
| [New Rust object](object.bin) | 475 | 473/473 |
| [Object placed using three other FDEs](placed.bin) | 525 | no mask |

## Evidence

Change types: non-ui

Proof of change: [main.rs](main.rs) keeps the stored value first and projects
`Option<(Mode, f64)>` from the DEX lookup. At +0x5b the compiler now emits
`mov r13b,1` then `movsd xmm1,[rip+disp32]`. The first relocation moves from
+0x5f to +0x62. [control.py](control.py) reverses just the tuple order in Rust.
That reproduces the entire prior 525-byte candidate and its seven differences,
including the old displacement offset, while preserving the debit/rate output.
The bytes establish a sufficient source choice. Other source forms may compile
identically.

Test results: Both fresh offline builds agree on the object, relocations,
data, unwind comparison and archived 2,309-row result. [records.json](records.json)
includes all hashes, callers, references, example outputs and control counts.
The 715 rejected changes include a bit flip at every target offset, the prior
candidate, missing and extra fields, wrong helpers, static data and dynamic
referents. The map also passed 4,618 additional Rust assertions per run after
inserting distractor assets and reversing the entry order.

Runtime logs: [offline.log](offline.log) records the complete object, placed
and target bytes, exact commands and checks. Only the independent Rust
programs ran. No captured node or visor execution.

## Reproduce

Use a fresh scratch path at the depth shown from repository root on Linux
x86-64. Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU c++filt 2.42
and Rust 1.95.0 with LLVM 22.1.2 were used.

```sh
p=research/work-items/RE-007-risk-fee-115
d=work/risk-fee
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/build.py" "$d"
python3 -B "$p/verify.py" "$d"
python3 -B "$p/control.py" "$d"
```

[build.py](build.py) stages the prior packet's locked Cargo project and
IndexMap users with [the existing quote](../RE-004-fees-perp-quote/quote.rs)
and its stake and volume methods. It substitutes the nested pricing request and
keeps the two separately called stake methods out of line. The real quote
replaces the prior dummy implementation. The release profile uses opt-level 3,
overflow checks, ThinLTO, vendored indexmap 2.10.0 and jemalloc. The path remap
reproduces the Location file string. The saved Cargo logs in scratch include
vendor cfg warnings. Pass `--write` after the scratch directory to regenerate
the extracts and records with verify.py.

## Implementation and comparison

The complete `.eh_frame` extent at 0xebcde4 covers [0x4487fa0,0x44881ad),
file offset 0x4486fa0. Six calls through RELATIVE slot 0x64e5b18 occur in
0x23f5460, 0x5911dd0 and 0x5912740. The 24-byte CIE matches. The source FDE must point to a decoded CIE
boundary and the linked symbol with its exact size. The verifier recalculates
the backward CIE offset at +4 and signed PC-relative entry at +8 for the
#115 layout. All 80 placed FDE bytes must match. Shifting the frame, CIE or
entry by one byte fails. Raw linked frames and VAs are archived in offline.log
because the source executable placement varies with the checkout path.
No LSDA or vtable edge was observed here.

[verify.py](verify.py) hides the entire target body before resolving the
object. It decodes each outside reference from its FDE start, verifies
instruction kind, full constants, location line/column/path, call FDEs and
GOT RELATIVE addends, then applies the object's 13 four-byte relocations as
destination + addend (-4) minus field VA. Only after placement does it
compare against the captured body. No field is skipped in this comparison.

| Object offsets, hex | Kind | Referent | Independent site(s) |
| --- | --- | --- | --- |
| 62, 1a2, 1ee | PC32 | 1.0 at 4592b0 | 4485c4d |
| 8d | PC32 | 5.0 at 4593d0 | 4485c6b |
| e1 | PLT32 | quote 3c15ba0 | 4485d69 |
| 112 | GOTPCREL | 64df4a0 → sdallocx 635de30 | 4486761 |
| 11f, 127 | PC32 | unsigned conversion masks 451210, 450170 | 4488a7f, 4488a87 |
| 13b | PC32 | 1e9 at 458d50 | 452607a |
| 17c, 18e | PLT32 | map hash 47172c0, index 3ed2910 | 4485c88, 4485ca0 |
| 1fa | PC32 | 6493b30 → indexmap/src/map.rs line 762 column 26 | 448672b |
| 209 | GOTPCREL | 64df620 → panic_bounds_check 1680cbf | 448673b |

The DEX +0x378 signed-minimum sentinel suppresses pricing. Otherwise +0x408
equal to signed minimum plus one selects the map at +0x3c0. An absent key
gives (1, 1.0), an explicit mode 3 suppresses pricing, and mode 0 selects
the reduced factor. The other DEX branch gives (0, 5.0). Representing the
optional 16-byte limit makes the byte-3 reader path safe to test. Its
production reachability through valid writers remains unknown.

The order carries builder, asset, tracker, 20-byte user, mode and cross byte.
At 0x4488080 the 64-byte request uses fixed notional 1,000,000,000.
The caller reads unsigned debit at quote +0x60, drops the optional vector
of 32-byte shares, converts the debit to binary64 and divides by 1e9. It
ignores the rebate at +0x68. [fixtures.rs](fixtures.rs) checks offsets,
calls the same release symbol and separately captures the quote debit.
Both match [the earlier static replay's](../RE-010-node115-exchange-perp-match-fees/)
input and output hashes, including case 4 debit 262,499, case 5 builder debit
520,000 and cases 18–19 saturated u64. The 19 archived changed outputs are
checked against their recorded before/after pairs. This run reuses the
archive and does not rerun its instruction interpreter.

## Results and limitations

One placed window is raw-equal. Standalone object equality depends on 52
relocation bytes. The caller uses the real Rust quote but this build still
differs in helper extents for quote (2,723/2,773), hash (355/371) and
sdallocx (152/165). Equal lengths of get_index_of and panic_bounds_check
alone prove no helper identity. No helper, linked executable, transaction,
component or gate credit is requested. Names and opaque layout fields remain
inferences. Next isolate the stack copies in 0x3c15ba0 with this request
layout while retaining the caller and debit checks.
