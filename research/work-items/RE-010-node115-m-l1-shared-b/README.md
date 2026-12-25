# RE-010 #3914 · l1-shared builder Debug tables

At main revision bf0aa906413e5f939677e90712503e713629347f, can a Rust
rebuild distinguish the complete OrderBuilderInfo field tables and the
nested SubBuilder tables even when their file bytes collide?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs. Static analysis only.

## Issue assessment

Valid partial work for [lalalune #3914](https://github.com/lalalune/hyperliquid-source/issues/3914).
The local RE-010-i3914-agent-tracker-emulation-115 packet identifies the
repository and issue. research/progress.json leaves identity false.
The high-orderbuilder and high-subbuilder packets already checked headers,
callback destinations and code. Registered data windows at this revision
have no overlap with these five extents. This adds input-section boundaries,
cross-object resolution, complete linked file images, static and dynamic
relocation comparisons and adjacent-table collision tests. No new code
windows or gates are claimed. Issue status was assessed offline.

## Reproduction

From repository root with Python 3.12.3, pyelftools 0.32, GNU binutils 2.42
and rustc 1.95.0 (59807616e 2026-04-14), run

    set -e
    p=research/work-items/RE-010-node115-m-l1-shared-b
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/replay.py" > work/m-l1-shared-b.log
    diff -u "$p/offline.log" work/m-l1-shared-b.log

The first two log lines are the exact compiler commands in a temporary
directory under work/. The build uses digest-pinned MIT project sources
address.rs and probe.rs from RE-001-node115-l1shared-high-subbuilder.
The replay imports RE-001-node115-l1shared-high-orderbuilder/verify.py
and its repository dependencies for FDE, code and reference checks.
Generation used the same Python command with --write. Default replay
rebuilds and compares every emitted artifact. Neither ELF is executed.
make doctor ran. make verify passed artifact and import checks then
stopped at the existing tools/elf_index.py packet digest mismatch.

## Observations

Each PC32 refers to the start of an eight-aligned, 32-byte input section.
The vector's item table resolves across codegen units via a defined
32-byte symbol. Each section has one R_X86_64_64 at +24. Its method
symbol, the linked static relocation and the linked RELATIVE addend
agree. Both PIEs have exactly one RELATIVE in each extent at +24.

| Debug role | #115 table | #115 callback | FDE bytes | Equal outside code relocation fields |
|---|---|---|---:|---:|
| User, shared by both formatters | 0x64b11a8 | 0x4301aa0 | 68 | 56 |
| Decibps fee | 0x64b6c40 | 0x5960b20 | 293 | 261 |
| sub_builders vector | 0x64b6c60 | 0x5b08c30 | 205 | 189 |
| vector item | 0x64a1950 | 0x5941770 | 221 | 189 |
| borrowed Decibps share | 0x64b6b00 | 0x53d4ce0 | 296 | 264 |

linked.bin concatenates rebuilt tables in row order. All 160 file bytes
agree, including 40 zero placeholder bytes. The 120 other bytes compare
without normalization. records.json retains the callback hashes, code
relocation fields, differences and target data addends. The replay checks
the callbacks over full readelf FDE ranges with only linked relocation
fields excluded from code equality. Target assignments come from
prior xref evidence. They are not independent address predictions.

The last four tables have identical file bytes. Swapping the actual
adjacent fee and vector objects in either direction passes byte equality
and fails method identity. An interior callback, missing or extra slot,
zero size and dirty placeholder also fail in each direction.

## Inference and limits

The linked graph supports the indicated Debug roles and a shared User
table. Concrete original Rust names, original compiler configuration,
global placement, transitive helper closure and module identity remain
open. candidates.json supplies five separate data rows and evidence
pins for coordinator review. No shared registry edits.
