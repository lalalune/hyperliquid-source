# RE-001 / #11364 / #3929: serialization unwind coverage audit and six rebuilds

Component: serialization. Worker 15; static Linux x86-64 node **#115** only.
Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**The issue's remaining first-party serialization record gap is already closed
on the inspected origin/main:** all 175 registered first-party windows have a
record in the five existing unwind packets, and all 175 recorded metadata
comparisons pass against the authenticated target. The packets' 202-record
count includes 27 dependency windows: 26 `vendored-crates`, one `rust-core`.
This packet reconciles those denominators and independently rebuilds six of the
175. It adds **zero new unwind-covered addresses** and requests no gate change.

## Evidence

Change types: non-ui

Test results: `make doctor verify` passed. Two clean six-function builds and
48 corruption controls passed. The address/extent audit passes for all 175
registered first-party windows, including 40 with LSDAs. `offline.log` retains
concise raw results and the initial audit-parser correction described below.
Full-suite/catalogue checks remain assigned to the coordinator. No inventory
or literal interpretation changed; `make reproduce` is not applicable.

Proof of change: `coverage-audit.json` lists every selected registry ID, target
address, size, supplying unwind packet, metadata result, and normalization. It
also lists all 27 excluded dependency addresses and hashes every Git input.
`measurements.json` retains six rebuilt symbols, unrelocated raw FDE bytes,
source/target CIE and program bytes, target FDE addresses, code hashes, masks,
exact compiler commands and controls. `inputs.json` pins 23 source/reader files.
All are identical to fetched origin/main
`0950eb3690130d187e3066a11819e5fa925b8080`; `provenance.json` also records the
preserved checkout base. No shared code, registry or existing packet changed.

Runtime logs: `offline.log` records static comparisons only. Neither captured
node/visor nor newly linked harness executables ran. New code/docs are MIT;
existing MIT reconstruction sources are referenced without modification.

## Coverage reconciliation

The audit joins exact start addresses **and checks complete FDE ranges**, using
the pinned Git revision's registry, not the older narrative counts. Scope is
`target=node115`, `component=serialization`, with no `dependency` attribution.

| Measure | Result |
| --- | ---: |
| Unique registered first-party serialization windows | 175 |
| Records across original 65, container 25, and waves 1/2/3 | 202 |
| Records for dependency windows, excluded from first-party scope | 27 |
| Missing records in the 175-window scope | 0 |
| Recorded range / CIE / program / header comparisons passing | 175 / 175 |
| Applicable LSDA / personality comparisons passing | 40 / 40 |
| Functions rebuilt independently in this packet | 6 |
| Newly covered target addresses | 0 |

The original issue text and the original encoder packets did not reflect the
later unwind waves. Enum encoders were already covered by wave 1; the refreshed
origin/main includes wave 3 covering the forward-frame encoders. They are
confirmation builds here, not additional coverage. The denominator difference
is dependency attribution, not 27 missing first-party functions.

For the 175-record audit, the source CIE's four-byte personality relocation is
excluded only for `zPLR`; the target personality slot must be `0x64efa28`.
CFA programs retain every opcode. Four terminal zero bytes are removed only
when an object-last FDE is exactly four bytes longer than the target program;
14 records use this normalization (56 bytes total). The old 65-window format's
zero augmentation-length byte is separated from the program before comparison.
No LSDA bytes are removed by the final audit.

**Parser boundary correction:** the first audit treated the generic type-table
endpoint as the complete compiler LSDA section extent, allowing at most three
trailing alignment bytes. This rejected four container records (`0x232b4e0`,
`0x232dae0`, `0x5824570`, `0x5824f20`) with four additional bytes. The final
checker preserves the original container packet's exact comparison of the
entire compiler-section-length span at the target LSDA pointer, bounded by
`.gcc_except_table`. All bytes match, including those four additional bytes;
none is discarded or presumed padding. A separately derived semantic LSDA
endpoint is not claimed for these compiler-sized spans. The initial failure
was a reader/extent-model discrepancy, not evidence of unequal target bytes.

## Six confirmation builds (ELF virtual addresses)

| Start | Existing authored model | Full body bytes | Range / CIE / CFA / header |
| --- | --- | ---: | --- |
| `0x58200f0` | enum6_usize | 792 | equal |
| `0x2cd6aa0` | enum6_ordered | 817 | equal |
| `0x542cfc0` | enum12_boxed | 762 | equal |
| `0x581ec90` | forward_frame_size | 1,217 | equal |
| `0x581f160` | forward_frame_vec | 1,591 | equal |
| `0x581dc30` | body9_size | 1,824 | equal |

Observation: six complete bodies total 7,003 bytes and match their committed
source hashes and relocation triples. Target binding has zero differences
outside 180 four-byte PC32/PLT32/GOTPCREL fields. All six unlinked bodies are
normalized-only; this packet makes no new raw-equal code or destination claim.

Observation: all six CIEs are `zR`, so **zero exception tables are applicable**.
The CIEs and all 332 FDE augmentation/program/padding bytes are byte-equal.
The six object FDEs occupy 428 bytes including headers. None requires terminal
padding normalization. Start/CIE-reference offsets are resolved structurally,
not compared as raw linked offsets. The target header locates the same FDEs.

Controls reject six enlarged ranges, six one-bit program changes, six one-bit
CIE changes, and all 30 ordered substitutions of another selected program.

## Reproduce from repository root

```sh
python3 -B research/work-items/RE-001-i11364-w15-enum-forward-unwind/replay.py
(cd research/work-items/RE-001-i11364-w15-enum-forward-unwind && sha256sum -c MANIFEST.sha256)
```

Default replay validates input pins, reads the **pinned local Git objects** for
the coverage audit, rebuilds six candidates, and requires identical committed
measurements. It does not fetch. For the audit alone:

```sh
python3 -B research/work-items/RE-001-i11364-w15-enum-forward-unwind/audit.py
```

`--write` regenerates observations; validation needs no write mode. Temporary
compiler output is created under `work/w15/` and removed. The historical source
builds use sequential rustc invocations, edition 2021, opt-level 3, overflow
checks, v0 symbols, a one-CGU embedded-bitcode rlib, and a four-CGU ThinLTO
harness with saved objects. `CARGO_BUILD_JOBS=2` is set; no package downloads or
services are used. `<build>` in the recorded commands denotes the temporary
build directory. Full versions: `versions.json` (rustc 1.95.0 / LLVM 22.1.2,
Python 3.12.3, GNU ld 2.42).

Source harnesses: `RE-005-node115-serialization-enum-size-encoders/harness/`
and `RE-005-node115-serialization-forward-frame-encoders/harness/`.

## Precise remaining limits

The 175-window record-existence and recorded-metadata checks pass; 169 of these
functions were **not rebuilt here**. Their compiler provenance/body binding
continues to depend on the original packets. Whole-node compared functions,
unregistered serialization functions, relocation/helper/data closure, original
source identity, behavior, and whole-ELF equivalence remain outside this packet.
Registry completeness is not established by joining its current entries.

The useful next scope for #11364 is other compared components' rebuildable
functions, or independent rebuilds of the remaining serialization harnesses;
there is no absent record left to extend within this pinned 175-window set.
