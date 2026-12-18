# RE-004 #3908 — Spot owner lookup and iterator initialization

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. Source base
`db7215915d`, specifically the MIT [slot collection probe](../RE-004-node115-spot-slot-collection/probe.rs).
The assets question is how the [spot iterator](../RE-004-node115-spot-iterator-compiled/README.md)
receives its 104-byte inner state and whether both owner representations
use the same live slot snapshot. The component ledger lists orderbook and
exchange claims for the converter with assets caller evidence. No change
to ownership, windows or acceptance gates.

## Evidence

| Role | Target FDE | Compiled | Raw equal positions |
| --- | --- | ---: | ---: |
| Owner conversion, prior | 0x23e0c90..0x23e0ee9 | 580 | 125 |
| Owner conversion, revised | same 601 bytes | 574 | 79 |
| Ring binary search, both builds | 0x24c6ea0..0x24c7067 | 455 | 435 |
| Slot snapshot, both builds | 0x22bb2f0..0x22bb871 | 1409 | 1355 |

These are positional counts starting at zero. No mask or byte credit
applies to either converter. The search and snapshot reproduce the full
target bodies after placement of 5 and 14 compiler relocation fields
respectively. The search already has dependency coverage under
`node115-foundation-map-search-24c6ea0`. The snapshot is accounted for
in the preceding packet. No second credit for either helper or the
other converter at 0x23e0a30.

The call at 0x22b3e0e supplies RDI output, RSI book and RDX owner.
At 0x23e0cb4 negating the qword at book+0xe8 selects the tree on signed
overflow. Its root and depth are at +0xf0 and +0xf8. The tree compares
the owner against 20-byte keys starting at node+0x3d0. Count is a u16
at +0x4ae. The equal branch selects node+8+88*i. Failure at a nonleaf
takes child[i] from +0x4b0, including i equal to count. The tree loads
the memcmp pointer once at 0x23e0cea and calls through r14 at 0x23e0d31.

The ring passes book+0xe8 and the owner to 0x24c6ea0 at 0x23e0d96.
The five indirect calls there use the same 0x64dfb50 GLOB_DAT memcmp
slot. Each compares a row key against the owner, reversing the operands
of the tree comparisons. For split rings, the first key at physical zero
is the pivot. Equality returns the length of the first contiguous slice.
The returned logical index in RDX is also checked on misses by the
standalone search control. At 0x23e0da0..0x23e0db6 an error tag or an
unsigned index at least the length prevents projection. Otherwise the
logical index plus head wraps by one capacity and selects row+24 with
112-byte stride.

A miss writes only the qword 2. A hit passes two identical four-qword
cursors, length and book+0x80 to the collector at 0x23e0e61. The cursors
hold root presence, zero, root and height from the selected value's tree
at +0x40. A null root forces length zero. Even a hit with an empty tree
reaches the collector. Its returned tree supplies the output cursors and
length. A null result root gives tag 0, a populated result tag 1. The
book pointer and copied owner follow at +72 and +80. The four bytes
starting at +100 remain untouched in these builds.

## Implementation and comparison

`converter.patch` is a Rust source delta applied only to a temporary copy
of the pinned probe. Exporting the Rust function preserves the return
pointer. Inlining the search wrapper eliminates the previous five-byte
tail jump. Mapping the optional owner after the lookup preserves the
unconditional height load before testing the slot root. These choices
recover observable data movement even though the positional count falls.
With a null slot root and synthetic inactive height 0xdead, the old
converter passes zero in both height fields and does not restore the
output address to RAX. The revised converter and target pass 0xdead
twice and return that address. This is a static storage probe. It does
not imply the inactive height is meaningful to Rust or the caller
requires RAX.

Both comparisons cover whole symbols and FDEs. `comparison.json` retains
the new object bytes, field offsets, symbol names, hashes, CIE and FDE
bytes and compact traces. `old.json` binds the old converter to the
[prior raw bytes](../RE-004-node115-spot-slot-collection/context.json).
0x7000000 is a synthetic address solely for its five-byte wrapper.
The CIE programs agree, with no LSDA for either FDE. The search FDE
range and CFI agree after the two pointers. Both converter ranges and
epilogue CFI differ. The search placement uses GOTPCREL with addend -4
on five decoded ff15 operands. The collector comparison reruns the
prior checker against the actual symbol called by each build.

## Reproduce

From repository root on Linux x86-64, with the pinned toolchain and
locked dependencies available offline, run

```sh
p=research/work-items/RE-004-node115-spot-owner-converter
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x23e0c90 --stop-address=0x23e0ee9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24c6ea0 --stop-address=0x24c7067 artifacts/node/115/hl-node
```

The script records compiler and parser versions, builds the previous
probe once and the revised probe twice with Rust 1.95.0 ThinLTO and
three codegen units, compares the probe objects and runs only Rust
fixture tests. The jemallocator dependency comes from the existing
locked spot-signal harness. Full flags are in check.sh.

## Results and limitations

The repository's x86_115 static instruction model traverses each
converter and its actual search with synthetic memory. No captured
program is run. Source references are bound in decoded instructions
only. The sole external effects modeled are signed memcmp results and
a supplied snapshot descriptor after validating all 80 argument bytes.
The intentionally invalid search-index case substitutes a successful
index equal to length. The search itself runs on the other ring cases.

Both comparisons pass 2,058 fixtures including all 16 heads, contiguous
and wrapped hits and misses, prefix-equal addresses, full leaves and
internal nodes with 12 children. All 139 target converter instructions
are traversed. The revised build skips only a nop at +0xcf. Both search
streams reach 136/137 instructions. The jump at +0x14b would require
zero room before the wrap, which is impossible for a valid head below
capacity. Eleven operand mutations fail independently of the body hash.
Each rejection and its input are recorded in the JSON.

These results are bounded by the decoded ISA model and synthetic
fixtures. They do not prove allocator behavior, valid private tree
layouts for all inputs, dynamic symbol resolution, panic handling,
whole-program linkage or component identity. The prior snapshot evidence
covers projection separately. The converter still splits the success
and miss tag writes, where #115 stores once at 0x23e0ec5. Next isolate
that return lowering without adding a stack copy of the owner.
