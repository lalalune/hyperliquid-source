# RE-009 / #3910 / #11391: upper writer return ABI and CGU controls

Component: storage. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `b24c5c05df`. Addresses are ELF virtual addresses.
Static analysis and independent compilation only; no captured executable ran.

## Bounded question

The preceding [writer specialization](../RE-009-i3910-b-writer-specialization/README.md)
left 0x582c300 at 260 target bytes versus 255 compiled bytes. Does returning
`&mut Self` across the update boundary, or changing the number of codegen
units, explain that remaining difference?

The independently authored adapter calls the existing production
`node115_abci_blake3::Blake3Hasher` and the probe uses the production
`SnapshotRoot`. Both update wrappers have `inline(never)` and perform the
same update. Only the return type and return expression change. Write is
inline and returns the full slice length in both builds. The compiler may
remove an unused return value; these are source-signature controls, not
proof that a distinct machine ABI survives optimization.

| Configuration | Present root | Optional child | Buffered writer |
| --- | ---: | ---: | ---: |
| Target | 300 | 316 | 260 |
| Unit return, 16 CGUs | 300 | 316 | 255 |
| Self return, 16 CGUs | 300 | 316 | 255 |
| Self return, 8 CGUs | 300 | 316 | 255 |
| Self return, 32 CGUs | 300 | 316 | 255 |
| Self return, 1 CGU | 614 | no separate symbol | no separate symbol |

**Negative result: no target match and no registered windows.** The two
16-CGU writer bodies have identical bytes outside the nine linker operand
fields (offsets 49, 150, 180, 195, 204, 215, 237, 245, 251). That is solely
a source-to-source comparison, not target equivalence. At one CGU the
selected root absorbs cleanup: absence of separate symbols is not missing
code or zero-length coverage. No unique original CGU count is inferred.

## Evidence

The target root FDEs at 0x4e51090 and 0x5b269c0 and writer at 0x582c300
are authenticated against the complete target digest and actual unwind
extents. records.json retains full unmodified target and compiled bodies,
source STT_FUNC extents, linker records, operand destinations and resolved
source GOT values. Target update slot 0x64df510 resolves to 0x160b3a0.
That dependency is an identity lead only here: the portable source update
and its wrapper are not claimed identical to the target implementation.
The prior packet retains target disassembly; this packet retains disassembly
of all five new builds. No target address or operand enters compilation,
no operand is placed or patched, and no twin is credited. Data/vtables,
transitive calls, full ELF identity and the storage denominator remain open.

The refreshed upper candidate census has 45 candidates / 28,040 bytes,
with five uncovered intervals / 10,826 bytes: 0x4468e30 (2,960),
0x5646410 (957), 0x57c6530 (2,948), 0x59ffa30 (3,467), and
0x5a72a20 (494). It reports 197 upper storage registrations and no extent
mismatches. This registry-derived candidate set excludes uncertain owners
and is not `total_function_windows`. Existing root registrations do not
supply helper identity. No progress gate changes.

## Reproduction

Run `bash research/work-items/RE-009-i3910-b-writer-abi/rebuild.sh`, then
`python3 -B -m unittest discover -s tests -p test_storage_b_writer_abi_115.py -v`.
The rebuild refreshes records and raw disassemblies for review. Pinned
inputs are in inputs.sha256. Linux x86-64, rustc 1.95.0 (59807616e),
LLVM 22.1.2, edition 2021, opt-level 3, ThinLTO, overflow checks,
tikv-jemallocator 0.6.0 and GCC 13.3.0. All dependencies are patched to
local sources; the committed Cargo.lock contains no crates.io registry URL.

Change types: non-ui

Proof of change: the controlled builds reject the return-signature-only
hypothesis and show that CGUs 8/16/32 do not distinguish this mismatch.
One CGU changes cleanup inlining. The corruption controls reject each
single-byte mutation and truncation, changed relocation destination,
changed target extent, and attempted equality credit.

Runtime logs: offline.log contains the actual offline builds, controls and
repository checks. No production source changes are justified by this
negative experiment. Next compare the licensed SIMD-capable BLAKE3 update
implementation across the crate boundary, keeping its actual references
uncredited until independently bound.

Test results: six focused Python controls and 158 database Rust tests passed.
`make verify`, `make reproduce`, `make catalogue-check` and the empty-output overlap check
passed. An initial Cargo test attempt failed because its target-directory
path was an existing file; the corrected directory passed. The repository
suite was launched and remains incomplete; no full-suite pass is claimed.
