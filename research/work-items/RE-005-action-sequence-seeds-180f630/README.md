# RE-005 #3912 · Three sequence reads in VoteGlobalVaultModification

Action-wire, Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF VAs and decimal displacement offsets. Reference f0ed5512ce
with the [Expected](../RE-005-action-expected-180f630/) and
[cleanup](../RE-005-action-vote-cleanup-18952d0/) packets.
No target or harness execution. No registry or gate changes.

## Evidence

The 1,732-byte FDE at 0x180f630–0x180fcf4 has three successive
next_element_seed calls. Can their inner dispatch distinguish them?
[seeds.py](seeds.py) follows global symbols from the direct executable's
24-unit inputs, separately for alt_action_readers and direct, and
keeps the five-unit direct definitions as a control. Identify callers
by their full section, symbol stem, relocation list and referents.
[objects.json](objects.json) retains full symbol hashes, unit names,
helper object digests, code, relocation fields, CIE and FDE bytes.

Each 24-unit definition spans 143 bytes. Compare all FDEs of that size
starting in [0x1400000,0x2624460). Only the compiler's four-byte
fields +69 (PLT32), +133 (PC32) and +139 (GOTPCREL) are masked.
Both compiled visitor forms have three possible destinations.

| Parent field | Observed helper FDE | Helper +69 | Evidence for prediction |
| --- | --- | --- | --- |
| +783 | 0x23413c0–0x234144f | 0x2650710 | 0x186f980 +813 refers to the same helper. Its inner visit_u8 symbol also occurs at 0x18500a0 +418 and +478 and at parent +749. |
| +827 | 0x2343640–0x23436cf | 0x26329b0 | 0x18711e0 and 0x1872160 both refer to the same bool decoder at +253. |
| +871 | 0x233e7c0–0x233e84f | 0x264b410 | The visit_u8 hash differs from the first helper. No independent witness distinguishes this copy from 0x233fbd0. |

The third field stays unresolved. For the first two, require exactly
one fixed-byte candidate selecting the destination predicted by the
specified peers. The location and overflow slot come from the two bool
callers at +331 and +337. These peers were selected after examining
the graph. This is a test of those particular relationships, not a
general symbol map. The external destinations above the lane boundary
are observations only. No body or ownership claim there.

## Implementation and comparison

[comparison.json](comparison.json) retains all six candidates and
the nine object-to-target checks. Eight match outside relocation fields,
including their complete CIE and FDE after placement. None has an LSDA.
The five-unit +827 helper inlines more code and spans 237 bytes.
Keep the extent mismatch, with no truncation or aligned credit.

For +783 and +827, encode destination minus field VA minus four.
Both helper bodies agree at all 143 bytes after these predictions.
The parent gains +749, +783 and +827, going from 1,711 to 1,720
equal bytes of 1,732. Its untouched Rust section agrees at 1,557
bytes, including all 1,548 outside relocations. Flip byte zero and
each predicted field in all three comparisons. All 12 mutations must
fail. Residual fields are +134, +351, +465 and +871. These experiments
use other parts of #115 and are diagnostics only. The helpers already
have dependency windows. No duplicate credit, independent link or
whole-component identity claim. Next check whether the Address reader
at 0x24257f0 can independently explain parent +134.

## Reproduce

Use the two sets of pinned offline Rust 1.95.0 RE-010 builds from
[decoder links](../RE-005-action-decoder-links-186c130/), ThinLTO,
opt-level 3, overflow checks and save-temps. Run from repository
root. [offline.log](offline.log) includes the static call listing.

~~~sh
p=research/work-items/RE-005-action-sequence-seeds-180f630
for dir in work/dec13 work/check14; do
  python3 -B "$p/seeds.py" --objects "$dir"/{24,5}
done
python3 -B "$p/seeds.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~
