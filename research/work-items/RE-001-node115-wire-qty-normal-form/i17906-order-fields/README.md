# RE-001 #17906 · Order type and optional client ID after WireQty conversion

Action-wire and assets. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 89df23d4ac8895ac5c4833c5959f2e13c7e24b18.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7 x86-64 detail, pyelftools
0.33. Static only. Uses sibling i17906-modify-order and i17906-writer-growth.

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-order-fields
python3 -B "$p/fields.py" >work/fields17906new
diff -u "$p/results.txt" work/fields17906new
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p '*wire*qty*.py' -v
```

## Evidence

The earlier ModifyAction comparison left two different field destinations
unresolved. In ELF VAs the 761-byte Order at 0x2893980 copies input
[0,16) to rsp+0x70 and passes this to 0x293ad50. The t wrapper tail
jumps to 0x2598f40. Its byte +9 comparison with 2 selects the limit
fallthrough or the alternate path. The limit, trigger and tif references
and helper calls are logged. RE-008-node115-order-json-writers already
identifies the pretty map entry. The shorter wrapper delegates this work.

Input [0x24,0x35) moves to rsp+0x86 in two pieces. The last byte lands
at rsp+0x96. When the first byte is zero, 0x2893bd7 skips the entire
c call. Otherwise 0x2893be6 calls 0x293bc40 with the tag still present.
This establishes a caller chain for node115-alt-action-serialize-2595e40
(label says caller not established). Its own zero-tag null path differs
from omission by this parent. It advances one byte and passes length 16
and capacity 34 to 0x2630fd0, which clears r8d before the indirect call
through 0x64e4d08. At 0x2eabb50 the prefix is 0x and this flag prevents
skipping a leading zero nibble. Both digit loads use 0x455d40.

## Implementation and comparison

Interpretation as Option<Cloid> follows src/node115-alt-trading-action-serialize
types.rs, bytes.rs and hex.rs. RE-010-alt-action-serializers supplies archived
Rust bytes, no new build claimed. results.txt records archive hashes, actual
FDE extents, bytes, masks and references. Both 55-byte wrappers agree with
the indicated sibling models on 43/55 raw and 43/43 fixed bytes each.
Offsets 11,21,46 mask four bytes each with addend -4. The keys, jumps and
common error GOT target are independently checked. All eight single-byte
mutations rejected. For c, the complete entry and serialize_raw agree on
249/275 and 232/260 raw, 247/247 and 232/232 fixed respectively. All
listed Rust relocation fields are four bytes with addend -4.

## Results and limitations

These are cross-references to existing windows. No new registration,
gate, whole Order identity or hosted result claimed. Generic symbol names
alone cannot distinguish variants. Other helper calls and panic data remain
open. Next check the independent Rust Order output against the target
quantity vectors with both client ID states.

Linux checks on the reference revision passed make doctor, make verify
and all 31 focused tests (tests.txt), including the shift counterfactual.
In make verify catalogue-check the latter failed with stale
research/catalogue/byte-coverage.json before packet staging.
