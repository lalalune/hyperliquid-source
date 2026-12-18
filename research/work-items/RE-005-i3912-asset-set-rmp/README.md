# RE-005 #3912 · MessagePack asset-set newtypes

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 25197b1045 and [LiquidateAction](../RE-005-i3912-liquidate-rmp/)
control dependencies. Action-wire callers, foundation / vendored-crates
allocation for both rmp-serde 1.3.0 specializations. All addresses
are ELF VAs. Static only.

## Evidence

The [owned tag 13 writer](../RE-005-i3912-net-child-owned/) calls
0x52f4f00 at 0x53cdd78. Its borrowed counterpart calls 0x52fba00 at
0x53cdfa6. Both pass the name UnvalidatedCollection. The two callee
FDEs check for length ten and the reserved name _ExtStruct. The error
path references the 14-byte text expected tuple. The ordinary path
tests the upper 32 bits of the count, uses an array header for lengths
that fit, and handles the unknown-length case via a temporary buffer.
The loop reads a dword through an iterator result. The fallback writes
to an owned buffer in both instances.

The earlier [RE-015 analysis](../RE-015-rmp-btreeset-u32-115/)
identified the unsigned set layout. This experiment uses its address
leads only. The [Rust probe](asset_set.rs) instantiates the library
writers for a BTreeSet of serializable u32 newtypes. Additional
iterator and sequence users model shared calls. The earlier parent
build outlined the collection implementation behind a 98-byte
wrapper. Here both 658-byte sections include the iterator loop.
The scalar control instead gives 656 bytes each. This supports
a wrapper but cannot recover the original type name.

## Implementation and comparison

[Recorded output](offline.log), [placements](comparison.json),
[compiler bodies](unlinked.bin) and [placed bodies](bodies.bin).
Two builds reproduce both sections. The same codegen settings with
the scalar control hoist the dword load above the compound test.
Swapping the two newtype candidates changes fixed bytes at +241,
+246 and +256. These functions are distinct.

| Complete FDE | Before placement | Fixed | After placement |
| --- | ---: | ---: | ---: |
| 0x52f4f00..0x52f5192 | 610/658 | 606/606 | 658/658 |
| 0x52fba00..0x52fbc92 | 611/658 | 606/606 | 658/658 |

[Comparator](compare_set.py) hides both extents with 00 then FF.
The two 850-byte integer-sequence writers 0x52f81d0 and 0x52f2d00
provide the ordered direct and indirect calls and two RIP loads.
Use their respective array, ordinary uint, fallback uint, end and
unwind calls. The ordinary and fallback uint symbols coincide only
in the owned object. Use the same ordered allocator, release, overflow,
allocation error and cleanup slots. The comparator checks the five
RELATIVE addends including the panic location pointer. It also checks
the complete error literal. The separate comparator at 0x5857e60
calls the same iterator three times, loading a dword at 0x5857f2d
and comparing another at 0x5857f3c. Its callee 0x513b420 is the
iterator placement hypothesis. Its key address at 0x513b5a9 has
stride four. A stride alone would also admit 0x5138db0.

Apply S - P - 4 to the 13 zero four-byte fields per body, using
the slot as S for GOTPCREL. All 26 individual field flips and both
opcode flips fail. Both placement predictions match completely. Each has 14 equal decoded
CFI rows and five equal LSDA call sites with all 32 LSDA bytes equal.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc/Cargo 1.95.0. Use the existing locked offline rmp0814 harness
control build to provide rlibs. No rmp-serde source annotation in
that control. [Build flags](build.sh) include opt-level 3, ThinLTO,
three codegen units, overflow checks and saved objects. Leave
work/stop7-model free while building the control.

```sh
P=research/work-items/RE-005-i3912-asset-set-rmp
L=research/work-items/RE-005-i3912-liquidate-rmp
python3 "$L/liquidate.py" work/stable9-control --build --control
for b in a b; do
  bash "$P/build.sh" work/stable9-control work/assetset10-$b
  python3 "$P/compare_set.py" work/assetset10-$b >work/set10-$b.log
done
diff -u work/set10-a.log work/set10-b.log
bash "$P/build.sh" work/stable9-control work/assetset10-scalar scalar
python3 "$P/compare_set.py" work/assetset10-scalar --scalar >>work/set10-a.log
diff -u "$P/offline.log" work/set10-a.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/compare_set.py" work/assetset10-a --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

Only the owned array header agrees outside relocations among the
nested Rust helpers tested in this build. The 471-byte iterator
has 18 fixed differences beginning at +257. The first lea uses r8
where the target uses rcx, both with [rdx + rax*8]. No register
normalization is applied. The borrowed header, both integer
writers and both end helpers differ in length. GOT pointee code,
panic data identity, nested placements, encoded CFI, vtables and
whole-ELF equivalence remain open. No gate change. Next compare
the 471-byte iterator with the independent registered rust-alloc
candidate and test whether a different codegen partition recovers the register assignment.

## Registration

The registry uses [compiler output](unlinked.bin) and the original ELF
relocations in [comparison.json](comparison.json). Both measured functions
qualify outside relocation fields and differ in raw bytes. Predictions in [bodies.bin](bodies.bin) use other #115 addresses
and serve only as diagnostics. No gate change.
