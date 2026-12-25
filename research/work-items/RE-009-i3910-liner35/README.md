# RE-009 #3910 • Four Foundation callees of Storage

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether compiler sections linked from other functions and data
predict each complete registered body. All four retain their Foundation IDs,
labels, boundaries and predecessor chains. No new windows, data claims,
component reassignment or full-scope gate change.

| Entry | Reconstructed role | Storage calls | Previous raw / length | Prior masked bytes | Compiler fields | Final raw |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x1546700` | Daily directory and stream constructor | 7 | 756 / 874 | 124 | 31 | 874 |
| `0x1546000` | Switch to hourly writing | 7 | 778 / 883 | 112 | 28 | 883 |
| `0x5b1f1c0` | Rolling writer cleanup | 6 | 305 / 360 | 68 | 21 | 360 |
| `0x1500b90` | Directory creation error closure | 5 | 98 / 115 | 24 | 8 | 115 |

The first prediction matched 87/88 fields, three complete windows and
2,229/2,232 bytes. The filesystem follow-up matched all four windows with no
mask. The resulting raw increase over the previous candidates is 295 bytes.
The 25 calls come from 15 distinct functions in the
[Storage ledger](../RE-009-i3910-storage-integration/edges.tsv). Replay decodes
each parent FDE and checks the call instruction, operand and any GOT relocation.
Six routing paths and the constructor at `0x5b57a00` use the same ordered pair
of GOT slots. The remaining eleven are direct calls.

## What was hidden

`verify.py` authenticates the ELF and fills all four complete code ranges
together before building the search image. It removes their FDEs from the
candidate pool. Zero and 0xcc fills must produce identical plans. Known starts,
lengths, existing role hypotheses, outside FDEs, relocations and data remain
visible. The predictor uses unlinked Rust bytes with zero relocation fields.
It writes each signed 32-bit value as destination + explicit ELF addend −
field address. Each repeated symbol binds once per section. The incoming
ledger, prior linked candidates and measured bytes are scored after placement.
No displacements come from a measured window.

`predictions.json` retains the initial plan, alternative and second experiment.
The recorded SHA-256 of the initial plan is
`3522f99f77eeac2cf151866199d957403e2506753a8872bdccadbb009541f7fb`.
The two follow-up placements together hash to
`f6cb352c7f4017b5da18e3366836ab3a25545f0be372c0c5ed46123c4df20e8f`.
These are reproducibility checks. The earlier reconstruction and addresses were
known before this work, and the failed first comparison informed the follow-up.

## Placement evidence and failures

* Rotation at `0x1546570` supplies calendar, format templates, Display and
  allocation references. Uniquely matched Day, Hour, UTC, stream open, retry,
  filesystem and panic functions check GOT choices. External memcpy and close
  use GLOB_DAT. The unwinder uses a checked PLT stub and JUMP_SLOT.
* The literal for the registration name also occurs inside the source path.
  Removing that occurrence leaves one standalone name. Both compiler source
  Locations match the path, length, line and column. The chosen Once table
  has two matched 102-byte methods referencing the same inner once.rs Location
  immediately before the daily Locations. The whole tuple, including String
  Display, comes from `0x154d390`. The file trackers supply a coherent competing
  tuple that misses offsets +119, +722 and +729. Their unwrap text and anyhow
  table agree with the first witness. The short panic template also agrees
  across both trackers and remove_file_if_exists.
* Initially the hourly cleanup at +548 used the I/O error drop called by the
  stream-release sibling, `0x14c4d00`. In the fresh object both roles shared
  one symbol. That rule missed bytes 548–550. The second experiment scanned
  disjoint FDE starts within 1 MiB on either side of the hourly root for
  six-byte RIP calls to the metadata slot from the matched is_file. Eight
  functions have those calls. Six also call matching 209-byte I/O error
  drops directly. All ten such calls select `0x150c590`, including both
  branches of is_file. This is a local selection rule. The nearest matching
  drop, `0x1538380`, also misses those three bytes. The successful complete
  follow-up differs from the first plan at one compiler field.
* Ten other 360-byte writer FDEs agree on 18 fields. For each, the nearest
  compiler-matched file and registration drops predict +284 and +336. The
  file callee's +23 predicts +80. All ten satisfy this rule among 29 file
  and 31 registration peers. The same rule selects `0x5b0b790`, `0x5b20840`
  and `0x582c410` respectively. Distances are empirical placement evidence.
* Of 15 directory-error peers, four use the same string-slice formatter as
  rotation. They agree on seven destinations. Each uses a distinct message,
  and the 19-byte ensure_dirs format program occurs once.
* The 892-byte retry and 133-byte release variants have no complete matches.
  Archived 895- and 132-byte witnesses serve those roles. The 173-byte error
  helper from the isolated directory probe differs from the observed 209-byte
  callees. No transitive equivalence follows from matching callers.

`comparison.json` retains operand bytes, per-body hashes, masks, old and new
scores, failures and frame records. Every single-byte flip, every one-unit
field change and all 82 prior mask controls were tested. Additional failures
cover a missing Day slot, displaced Location, swapped vtable methods, duplicate
format literal and missing nested file peer. Hourly and directory normalized
frames agree. The constructor's compiler CFA has four extra trailing
DW_CFA_nop bytes. The archived writer lacks a compiler frame, so the check
there uses all ten identical outside frame records. No unwind credit is
claimed. These observations establish caller bytes and selected references
only. They leave runtime behavior, complete dependency identity and the whole
ELF open.

## Offline replay

From the repository root with Python 3.12 and Capstone 5.0.7 installed, run

```sh
p=research/work-items/RE-009-i3910-liner35
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The primary compile-only run used Rust 1.95.0, LLVM 22.1.2 and one low-priority
Linux CPU on an existing Boat container. `build.sh` reuses the archived
[daily drivers](../RE-001-node115-foundation-daily-liner/) and
[record writer driver](../RE-001-node115-foundation-record-writer/main.rs).
`compiler.json` contains 18 sections from eight objects with relocations,
constants, normalized frames and object hashes. `sources.json` indexes 16
outside compiler records. The three remaining unlinked writer sections come
from [RE-012 compiled.json](../RE-012-node115-node-runtime-rejection-task/compiled.json).
Their own packet supplies the Rust sources and build instructions.

To repeat the fresh extraction use a private Linux checkout with the build
inputs and locked Cargo cache already present. `INPUTS.sha256` records the
primary source snapshot including tests. Other path dependencies came from
the existing checkout. During the build a concurrent change removed the
`#[inline(always)]` between the enabled tokio-supervision cfg and fn names
in src/node115-base/src/registration.rs. The build input still had that
attribute and hashes to
`0a88065cd117c9b372f3b9faa3e6e24680591c05130b82122530b56b3c2a085a`.
The private projection restores that attribute and the original argument
owner, and checks all 176 input hashes. Normal replay uses the frozen
compiler export.

```sh
python3 -B research/work-items/RE-009-i3910-process-lock/project.py liner35 work/liner35-inputs
(cd work/liner35-inputs && sha256sum -c "$p/INPUTS.sha256" && \
    bash "$p/build.sh" target && python3 -B "$p/verify.py" --objects target)
```

`build.log`, `extract.log`, `rebuild.log` and `offline.log` record the build,
export, object-backed replay and stored-record replay. The optional
`--propose PATH` requires exactly the predecessor registrations in
`prior.json`. Neither the captured node nor a compiled probe was run.
