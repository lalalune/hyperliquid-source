# RE-005 #3912 · Expected strings in Action sequence decoders

Component action-wire, Linux x86-64 node #115. Static input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. Base f26232e2350666596b36899432c03a7c88b9b1ec
and the [decoder links](../RE-005-action-decoder-links-186c130/),
[frames](../RE-005-action-decoder-unwind-18a3bd0/) and
[cleanup](../RE-005-action-vote-cleanup-18952d0/) packets.
No captured binary or harness execution.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Can the other sequence visitors identify the ambiguous error data in
0x180f630 and its peers? [objects.json](objects.json) records one
24-unit direct-reader object containing 33 of the 34 non-reused
visit_seq sections between 0x180f630 and 0x1876720 inclusive.
0x1874120 has no qualifying section in that object and is excluded.
Each body must agree with the Rust section recorded by the unwind
packet and the complete unplaced RE-010 source. All PC32 relocations
have addend -4. Their data fall into three groups.

* 89 expected-message descriptors. Each has one ABS64 pointer to
  constant bytes, then their length. Every string occurs as a slice
  at eight different addresses in .data.rel.ro.
* 89 references to one 32-byte Expected vtable in the object. Zero
  drop pointer, size 16, alignment 8, then an ABS64 reference to
  Expected::fmt for &str. At 0x641ce90 the final RELATIVE addend is
  0x5c4f180. The method body falls outside this lane.
* 54 references to one 24-byte source location defined in a separate
  codegen unit. At 0x642e2b8 the 64-byte path points to 0x4366e1.
  Line 1096, column 17 and the suffix src/de/value.rs agree.
  The harness uses serde_core 1.0.229 with a 98-byte path. No claim
  of raw equality for the location record itself.

For each visitor, exclude that visitor's entire set of references.
All 32 remaining visitors must select a single vtable address and a
single location address. Validate the corresponding data and select
the first matching slice following that vtable. Require exactly one
candidate within 0x3000 bytes above the vtable. This proximity rule
was inferred after inspecting the data. It is specific to this group.
At 0x180f630, field +40 selects 0x641d2f0 with pointer 0x5c9712 and
length 50, “struct VoteGlobalVaultModification with 9 elements”.
The next equal descriptor is at 0x6420438. Field +47 selects the
vtable. At +1497 the overflow path selects the source location.

## Implementation and comparison

[expected.py](expected.py) places the inferred addresses in the prior
Rust sections at the original relocation sites using destination minus
field VA minus four. [comparison.json](comparison.json) retains all
candidate addresses, offsets, hashes and before/after comparisons.
Flip byte zero and one bit in every placed field. Substitute the second
equal descriptor for the first slice reference in each visitor. Each
change must fail with the residual masks unchanged.

| Complete FDE [start,end) | Raw before | Raw after |
| --- | ---: | ---: |
| 0x180f630–0x180fcf4 | 1627 | 1711/1732 |
| 0x186c130–0x186c989 | 2033 | 2116/2137 |
| 0x18711e0–0x1871335 | 321 | 341/341 |
| 0x1871850–0x18719a5 | 321 | 341/341 |
| 0x1872160–0x18722b5 | 321 | 341/341 |
| 0x1876720–0x1876888 | 340 | 360/360 |

All 33 existing windows improve, from 17,427 to 18,350 equal bytes
of 18,574. Four raw and 29 relocation-qualified, with 72 remaining
fields. All 33 prior and 33 resulting hashes are distinct. No new
extent, dependency, twin or gate credit. The two failed visit_u8
predictions at +351 and +465 in 0x180f630 remain masked. Both targets
are beyond this lane. Next examine the three in-lane next_element_seed
transfers at +783, +827 and +871.

## Reproduce

Use the locked RE-010 Linux x86-64 harness with rustc 1.95.0, ThinLTO,
opt-level 3, overflow checks and save-temps. The two object sets in
[offline.log](offline.log) are from the independent decoder builds.
Run from repository root, with fresh target directories when building.

```sh
p=research/work-items/RE-005-action-decoder-links-186c130
d=research/work-items/RE-005-action-expected-180f630
for dir in work/dec13 work/check14; do
  CARGO_BUILD_JOBS=4 python3 -B "$p/extract.py" --build "$dir/24"
  python3 -B "$d/expected.py" --objects "$dir/24"
done
python3 -B "$d/expected.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
```
