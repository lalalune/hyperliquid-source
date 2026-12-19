# RE-006 #3915 · Pretty JSON Point writer at 0x2d1f140

Orderbook. Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0c49ae0447. New work MIT. Static only, no gate change.

## Evidence

The [MessagePack comparison](../RE-006-node115-orderbook-hyperliquidity-points/)
left the 589-byte pretty writer open because one entry remained inline.
All VAs below are ELF addresses. In each row, OrderSzPoints+0x91
calls a 974-byte writer whose +0x1af calls the selected Point FDE.
The first and second entry call sites in Point are +0x6b and +0x99.
The last two columns show bytes equal before and after placement.

| OrderSzPoints | Intermediate | Point range (end excluded) | o entry | p entry | Raw | Placed |
|---|---|---|---|---|---:|---:|
| 0x2d1f590 | 0x25a7f70 | 0x2d1f140..0x2d1f38d | 0x258f3f0 | 0x258e760 | 533 | 581 |
| 0x38bd250 | 0x46424c0 | 0x38bcbf0..0x38bce3d | 0x464dea0 | 0x464a3c0 | 539 | 583 |
| 0x5188470 | 0x5087b50 | 0x5187f40..0x518818d | 0x50708e0 | 0x5079bc0 | 537 | 581 |

## Implementation and comparison

Reuse the MIT Point with optional o skipped at default, followed
by the newtype price p. The binary roots retain the pretty vector
and action writers, a wide reserve and the two entry functions.
Both entry calls are out of line. A separate build removing the
explicit entry roots gives the same bytes and all 14 relocation
tuples including symbol names. Retaining these roots is sufficient
in this build and their necessity is ruled out. The exact cause of
the earlier inlining difference remains unknown.

Two fresh sets of 16 hyp CGUs agree byte for byte. raw.bin is the
shared STT_FUNC before placement. bodies.bin stores three placements
in table order. records.json records the original ELF RELAs,
predicted destinations by field offset and both remaining masks.
All three complete zR FDEs match after placement of the initial PC
and CIE distance, with zero padding change and no LSDA. See offline.log.

Predict 12 destinations in each writer without reading those fields.
Use the sibling 272-byte MessagePack Point at 0x2d1f030, 0x38bce40
or 0x5188190 for o and p (fields +124 and +182 decimal). Use the
parent reserve call and two panic Locations for the four reserve
calls and two Location references. Compare both source coordinates
(serde_json ser.rs 2022:9, 2032:9) and the path suffix. Validate
the four earlier TWAP GOT bindings against the dynamic relocations,
including memcpy GLOB_DAT. Each formula is S - 4 - P. Reject a
bit flip in each placed operand, both endpoints, a short or long
body and substitution of the next placement.

## Results and limitations

Three distinct FDEs, one compiler body, 1,609/1,767 raw bytes and
1,745/1,767 after 36 placements. Three relocation-qualified, zero
fully equal and zero unmatched. Only the four-byte PLT32 fields
at +108 and +154 remain masked in each. The o helper measures
587 bytes here against 348/221/348. The p helper measures 470
against 252 in each. The 16-CGU reserve is only
127 bytes. Two additional builds with 12 CGUs for the binary
give the identical 589-byte Point text and a 142-byte reserve at
all four direct call sites. reserve.log compares that helper to
0x231e050, 0x43bd910 and 0x5963a10. Of 426 bytes, 392 agree raw
and all agree outside three relocations per body. Its two error
calls and finish_grow call remain masked. No helper, vtable,
global data or final-link credit. The o pair at 0x258f3f0
and 0x50708e0 calls an integer formatter at +0x5e and memcpy at
+0x8b. The shorter 0x464dea0 calls 0x37be790 at +0x4b. That callee
contains both the digit-pair table load and the memcpy call at +0x160.
The other two formatters reference identical 00 through 99 tables.
This explains a difference in call structure. The generic instances
in RE-010-alt-action-serializers receive no new credit here. Next
test the entry writers with the JSON key path outlined separately.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e). Use fresh target
directories. build.sh copies the locked sibling harness under work,
changes only the relative vendor path and binary roots, and uses
offline release ThinLTO, 16 CGUs, overflow checks and saved objects.
No captured or built binary runs.

```sh
p=research/work-items/RE-006-point-json-2d1f140
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" a
bash "$p/build.sh" b
bash "$p/control.sh"
bash "$p/reserve.sh"
python3 -B "$p/point.py" >work/i83/point.log
cmp work/i83/point.log "$p/offline.log"
python3 -B -m unittest tests.test_orderbook_hyperliquidity_points_115
```

Use point.py --write --register to reproduce the blobs, records and
windows and invoke the sibling orderbook registrar. Stage the packet
before make catalogue, then run make verify catalogue-check.
