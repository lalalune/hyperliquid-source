# RE-005 #3912 · Owned NetChildVaultPositionsAction MessagePack writer

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 25197b1045 plus the adjacent
[LiquidateAction experiment](../RE-005-i3912-liquidate-rmp/).
All addresses are ELF virtual addresses. Static only.

## Evidence

[Dispatcher tag 13](../RE-005-i3912-action-rmp-fields/operands.tsv)
has its displacement at 0x4d86d80 + 6798. The call at 0x4d8880d
selects the complete .text FDE [0x53cdc20, 0x53cde74). At 0x53cdc38
the writer reads a byte at serializer +0x1b and constructs either
0x83 or 0x93. The former path writes the field keys. At 0x53cdccb
the 0xb3 marker precedes a 19-byte key assembled from a 16-byte load
and an overlapping four-byte store. At 0x53cdd16 the input advances
24 bytes. The 0xa6 store at 0x53cdd35 precedes the inline bytes for
`assets`. At 0x53cdd6d the writer supplies length 21 for
`UnvalidatedCollection`. This supports the derived Rust struct in
[src](../../../src/node115-alt-trading-action-serialize/src/payloads.rs),
with a child address set and wrapped asset set.

## Implementation and comparison

The [comparator](compare_child.py) selects the 596-byte Rust STT_FUNC
from the shared harness. The disposable rmp-serde 1.3.0 annotation
keeps serialize_newtype_struct out of line. The same build without
the annotation gives 580 bytes. Two clean builds with it agree.
[Log](offline.log) and [fields](comparison.json) preserve hashes,
lengths, each field and the nested helper mismatches.

Erase the entire measured FDE with zeros, then FF. Both predictions
agree. Resolve two PC32 fields from the borrowed sibling 0x53cde80
by matching the complete object constants. Resolve nine PLT32 fields
using the following independent callers.

* Intersect calls from 0x53036f0 and 0x4e0e590 with the compiler
  bodies outside their relocation fields. This selects write_str
  0x57cf5d0 twice and reserve 0x5963a10 five times.
* The [relationship writer](../RE-010-i3925-vaults-relationship/)
  at 0x4e0e590 calls the only 701-byte candidate among its callees
  reaching Iter::next 0x5138730, write_str and write_array_len
  0x57cee80. This selects 0x527bfb0 among the
  [address set twins](../RE-001-i3925-vaults-btreeset-collect-seq/).
* The variant writer 0x53036f0 calls the only helper among its
  callees containing the reserved-name comparison prefix and calls
  to 0x513b420, 0x57cfd20 and 0x57cee80. This predicts 0x52f4f00,
  the owned unsigned set path. The helper identities are inferences.

Apply S - P - 4 only at zero four-byte placeholders. The
[unlinked body](unlinked.bin) has 559/596 equal bytes and 552/552
fixed bytes. The [placed body](bodies.bin) matches 596/596 with no
masks. All 16 decoded CFI rows agree, neither side
has an LSDA. Reject an opcode flip, a one-byte truncation and an
eight-byte shift at each of the 11 fields.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42, rustc 1.95.0. The parent script uses the locked
RE-010-i3912-action-serializers-rmp0814 shared harness, offline,
ThinLTO, 16 codegen units, opt-level 3, overflow checks, save-temps.
Keep work/stop7-model free during builds.

```sh
L=research/work-items/RE-005-i3912-liquidate-rmp
P=research/work-items/RE-005-i3912-net-child-owned
python3 "$L/liquidate.py" work/stable9-a --build
python3 "$L/liquidate.py" work/stable9-b --build
python3 "$L/liquidate.py" work/stable9-control --build --control
for b in a b; do
  python3 "$P/compare_child.py" work/stable9-$b >work/net10-$b.log
  python3 "$P/compare_child.py" work/stable9-control --control >>work/net10-$b.log
  diff -u "$P/offline.log" work/net10-$b.log
done
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

The same build produces 1184 vs 701 bytes for collect_seq and
98 vs 658 for serialize_newtype_struct. Neither helper earns credit.
Nested calls, allocator paths, data, vtables, encoded unwind and
whole-component identity remain open. The borrowed sibling is already
registered by RE-001-i3925-vaults-rmp-serializers-wave1. No twin credit
or gate change. Next isolate the inlining of the asset iterator at
0x52f4f00 and its borrowed counterpart 0x52fba00.

## Existing registration

At 34876bfa58 the copy scan already covers this FDE as
`node115-dcopy-53cdc20`. Its source at offset 0 in
[RE-005-i3912-owned-child-vault](../RE-005-i3912-owned-child-vault/bodies.bin)
agrees with all 596 [compiler bytes](unlinked.bin) and the
11 relocation fields agree. One relocation-qualified comparison,
zero raw matches and no additional window. [Address predictions](bodies.bin)
test the differing destinations in this copy and receive no raw credit.
