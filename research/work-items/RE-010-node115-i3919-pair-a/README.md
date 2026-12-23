# RE-010 #3919 · Exchange Pc writer call destinations

Can the two Exchange MessagePack writers be placed using Rust relocations and
references outside both measured bodies? **Yes. All 19 calls and three key
references agree.** This packet covers two existing `exchange` windows.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
All ranges are linked ELF VAs with exclusive ends. For these .text VAs,
file offset = VA − 0x1000. The verifier uses section headers.

## Evidence

Change types: non-ui

Proof of change: The [registered Rust comparison](../RE-002-node115-pc-field-writers/windows.json)
leaves 22 operands unplaced. Recompiling the [stock Rust probe](../RE-009-node115-abci-pc-stock-rmp/)
and placing its fields increases exact equality from **1,014 to 1,083 bytes**
across those same two complete FDEs. Zero new ranges. Before placement both
were relocation-qualified only. After placement both match raw, with zero
masked-only or unmatched writers.

| .text range | FDE VA | Unplaced raw | Outside RELAs | Placed, no mask |
| --- | --- | ---: | ---: | ---: |
| 0x3694d30..0x3694ec3 | 0xe005e0 | 367/403 | 359/359 | 403/403 |
| 0x3695200..0x36954a8 | 0xe00678 | 647/680 | 636/636 | 680/680 |

Test results: Both fresh one-job builds produced identical selected functions
and RELAs. The verifier rejected all 22 one-byte shifts, 22 alternate
destinations, 22 field omissions, 1,083 individual low-bit flips and four
end truncations. The alternatives use the other writer family, a separate
reserve FDE at 0x231e050 and the same letters at 0x924675..0x924678.

Runtime logs: [Offline log](validation.log), [original object RELAs](compiler.rela)
and [records](records.json). Records include unplaced and placed hex, offsets,
operands, FDE hashes, helper results and 59 witness sites keyed by instruction
VA, each with owner VA, instruction bytes and destination VA.

## Observations and placement inference

The issue counts predate this checkout. The base shows 1,004 Exchange windows.
Local `origin/main` at `f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e` shows
1,018 and retains the same four candidates. The #115 seed list is empty.
The [BookFlags](../RE-010-node115-bookflags-signed-entry/) recheck at
0x3699620 has zero fixed-byte differences. The [row](../RE-001-node115-l1-ust-row/)
at 0x40630d0 still differs at offsets 485, 517, 1034, 1523, 2244, 2552,
2744 and 2788. Those two rechecks use archived compiler output only.

1. The Locus writer at 0x3699a90 calls 0x37bb4f0 at 0x3699def. Its
   0x37bb637 call reaches 0x418d3e0. This collector calls the measured
   writers at 0x418d66e and 0x418d7f7. The preceding two direct calls in
   instruction order are at 0x418d5e4 and 0x418d61d for the first, then
   0x418d753 and 0x418d7a0 for the second. Each array-length/uint pair
   selects exactly one of [six known encoder groups](../RE-002-node115-rmp-serializer-link/).
   The verifier checks the four role calls in each of three other FDEs per
   selected group. The same family assignment within each writer is an
   inference tested by the final comparison.
2. The compiled map and array helpers match their selected FDEs outside
   their own RELAs. Twelve reserve calls across these four helpers agree
   on 0x43bd910, also reached at 0x418d9f9. Their Rust reserve symbol
   matches the six references in the owned writer.
3. A separate [JSON writer](../RE-004-i3908-p02g-order-core-pretty/windows.json)
   at 0x3694ed0 matches its 811-byte Rust template outside relocations.
   Its one-byte key loads at 0x3694f75, 0x3694fc5 and 0x3694ff6 point to
   `p`, `P`, `c`. Their values select the corresponding one-byte Rust
   object sections. This supports literal reuse. Concrete type identity
   across codecs and component ownership of the JSON writer remain separate.

| Rust operation | Borrowed 0x3694d30 | Owned 0x3695200 |
| --- | --- | --- |
| write_map_len | 0x3d4f6d0 | 0x3d4f9a0 |
| write_array_len | 0x3d50270 | 0x3d50540 |
| write_uint × 3 | 0x3d517e0 | 0x3d51450 |
| write_str × 3 | 0x41c6110 | inline |
| key bytes | 0x79c5d4, 0x79c6dd, 0x79d2d8 | inline |
| do_reserve_and_handle | no direct calls | 0x43bd910 × 6 |

## Implementation and replay

The MIT [Pc model](../RE-009-node115-abci-pc-stock-rmp/types/src/lib.rs)
uses optional nonzero quantities and an optional u64. Its two
[writer paths](../RE-009-node115-abci-pc-stock-rmp/src/lib.rs) use
unmodified rmp-serde 1.3.0, rmp 0.8.14 and serde 1.0.229 under the
[existing lock](../RE-009-node115-abci-pc-stock-rmp/Cargo.lock).
The jemalloc ABI fixture supplies build context. Rust 1.95.0, LLVM 22.1.2,
ThinLTO, opt-level 3, overflow checks, 16 codegen units, saved temporaries.
Both compiler runs used the Cargo commands in [build.sh](build.sh).

[verify.py](verify.py) checks each full STT_FUNC and the registered field
layout. It resolves by full object symbols before removing Rust hash suffixes
from the JSON display. PC32 data and PLT32 calls use signed little-endian
i32 equal to destination − 4 − field VA. Both predictions are computed
before either target body is read for comparison. FDE starts are looked up
in .eh_frame_hdr and checked against the CIE encoding and .eh_frame range.
Only the cited FDEs and xrefs are in scope. No captured program or probe runs.

From the repository root, with Python 3.14.10, Capstone 5.0.7 and the
installed Linux Rust toolchain, start with unused scratch build directories
`work/i3919-pair-a/{a,b}`. For repeat checks of existing builds, skip build.sh.

```sh
set -eu
p=research/work-items/RE-010-node115-i3919-pair-a
w=work/i3919-pair-a
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/verify.py"
for run in a b; do
    objdump -r "$w"/"$run"/release/deps/pc-*.deps_pc-*-cgu.02.rcgu.o.rcgu.o |
        sed -n '/^RELOCATION RECORDS FOR \[.text/,/^$/p' > "$w/$run.rela"
done
cmp "$w/a.rela" "$w/b.rela"
```

## Results and limitations

Six distinct helper bodies agree outside compiler relocations. The six
`write_uint` calls resolve to two destinations. This build emits **1,966 vs 626**
bytes for the borrowed implementation and **926 vs 901** for the owned one.
Neither unequal extent receives aligned-byte credit. Eleven other uint
references corroborate the former destination. The [separate encoder build](../RE-002-node115-rmp-encode-link/)
matches the latter in full. The verifier checks both observations.

The historical source types, inlining decisions, recursive helper placements,
unwind identity and whole ELF remain open. No registry edit, gate change or
new denominator credit. Repository-wide checks belong to the coordinator.
Next isolate the outlining of the fixed-width helpers in the 626-byte
0x3d517e0 implementation.
