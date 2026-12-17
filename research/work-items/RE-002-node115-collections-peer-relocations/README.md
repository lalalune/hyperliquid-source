# RE-002 · Core and alloc references in five Rust censuses

Foundation utilities #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [replay](rebuild.py) uses the registry at
`725a13736b03a618c3ad19411367657d82684c84`.

Can separate copies of a Rust compiler section recover the missing references
in existing collection and drop functions? Of 2,130 complete .text FDEs tested,
456 now match every byte (125,367 bytes), 1,444 improve with fields still
open and 230 stay unchanged. The 1,900 replacements add no address coverage.
The [raw report](comparison.json) preserves the full trials and the differences
after failed operands are restored to their compiler values.

| Rust 1.95.0 input | Tried | Improved | Fully equal | Bytes in fully equal functions | Additional equal positions |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/) | 330 | 330 | 197 | 30,361 | 6,969 |
| [Wave 20 B](../RE-001-node115-wave20-unattributed-b-census/) | 916 | 915 | 185 | 49,832 | 16,140 |
| [Collections](../RE-002-node115-collections-monomorph-census/) | 751 | 522 | 65 | 26,401 | 10,991 |
| [BTree layouts](../RE-002-node115-btree-layout-census/) | 130 | 130 | 9 | 18,773 | 5,354 |
| [Sysroot generics](../RE-002-node115-sysroot-generics-census/) | 3 | 3 | 0 | 0 | 33 |
| Total | 2,130 | 1,900 | 456 | 125,367 | 39,487 |

## Evidence and inference

1. Use only active core and alloc entries with unplaced fields pointing to the
   original compiler output. The five censuses document the independent
   Rust harnesses, source terms and build options. This analysis reuses
   their pinned compiler bytes. It excludes alternate placements, exact
   inputs and 23 active vendored functions. Check all 2,721 input hashes,
   disjoint .text FDEs, original masks and target bytes. No captured code ran.
2. Match exact unlinked bytes and ordered relocation offsets, kinds and
   addends. For the 442 templates use the [earlier partition and address
   rules](../RE-002-node115-sysroot-peer-relocations/README.md). In each
   band with at least two members reserve its lowest address. When none
   qualify, reserve the lowest member of the whole template. Select the
   nearest reserved member in the same band first, breaking ties by lower
   address. There are 591 reserved functions, 465 used directly.
3. In reserved functions only, recover the reference as signed displacement
   plus field address minus addend. Replacing those four-byte fields with
   zero must restore the compiler output. Across the bands separated at
   0x2e00000 and 0x4700000, 688 of 708 translation keys have one answer.
   Use that answer if available, otherwise keep the reference and adjust
   direct self calls to the new caller. These rules alone match 450 functions.
4. For a non-self PLT32 call less than 4,096 bytes from the reserved caller
   start, try the same relative distance only when both destinations start
   complete .text FDEs of identical length. This uses unwind metadata alone.
   The [offline trials](offline.log) include other thresholds on this same
   artifact. The selected rule predicts 20 calls and adds six full matches.
   This is a within-image result. It cannot estimate accuracy elsewhere.
5. Freeze all destinations before comparing any measured body. For each
   compiler field, write the signed dword destination + addend − field
   address. A rejected field reverts to four zeroes. Retain the [rejected
   full trials](rejected.bin) and [final bytes](placed.bin), including
   unchanged results. Only surviving fields are masked in the separate
   relocation comparison.

At 0x14472f0 the compiler section for a 195-byte drop matches the unlinked
section at 0x1425640. That peer calls 0x1425710 and 0x14255c0 at offsets
158 and 177. The relative distances +208 and −128 predict 0x14473c0 and
0x1447270, with 35- and 123-byte unwind ranges respectively. All six
references match and raw equality rises from 174 to 195 bytes.

| ELF field | Proposed | Equal dwords | Unresolved |
| --- | ---: | ---: | ---: |
| PC32 | 837 | 703 | 134 |
| PLT32 | 4,624 | 2,128 | 2,496 |
| GOTPCREL | 7,867 | 7,689 | 178 |

Shifting each accepted destination by eight breaks all 10,520 matches.
The original inputs have 577,495 equal bytes. The full trials have
619,140 including incidental matches in rejected fields. The retained
results have 616,982 equal positions across 626,673 bytes. The 9,691
remaining differences all fall within the 2,808 unresolved fields.
Generic types, helper identity, data at referenced addresses, other shared
code, unwind bytes and the complete link remain open. No gate changes.

## Registration and replay

The original Wave 20 replay rejected the 1,245 new placements. It now
checks the pinned report and each [archived input](previous.json) against
the original priority merge before applying this subset. Its original
3,910 full placements remain separately checked. The layout and generics
tests required the unlinked mask on the active row. They now check the
archived mask and the same identity and bounds. The collections census
treated unchanged trials as duplicate claims. They are listed under
`unchanged` separately from registered `records`. The independent test
reconstructs both sets, including every failed proposal. The 1,070
concurrent changes in #8806 affect disjoint entries.

At the repository root on Linux with Python 3.14.10, the authenticated
artifact and the original registry available in Git, run the following.

```bash
p=research/work-items/RE-002-node115-collections-peer-relocations
mkdir -p work/3906-sysroot-remaining
git show 725a13736b03a618c3ad19411367657d82684c84:research/byte-windows.json > work/3906-sysroot-remaining/base.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" --registry work/3906-sysroot-remaining/base.json
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
python3 -B -m pytest -q --tb=short tests/test_{collections_peer_relocations,wave20_consolidation,btree_layout_census,sysroot_generics_census,collections_monomorph_census,wave20_unattributed_a,wave20_unattributed_b}_115.py
make verify catalogue-check
```
