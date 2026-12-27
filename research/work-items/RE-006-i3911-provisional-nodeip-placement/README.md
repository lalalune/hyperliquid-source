# RE-006 #3911 · Provisional NodeIp operands

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv) lists
15 functions without a published transport ownership answer. Two were
already raw-equal. This packet places the 210 remaining compiler fields in
the other 13 bodies, moving 5,538 of 6,307 equal bytes to 6,307 of 6,307.
No ownership change, acceptance gate or new function is claimed.

## Evidence and limits

The object slices and empty field sets in inputs.json are the existing
registry candidates, including their partial placements. Eight are in
fp-action-wire.json and five in deps-wave-3929.json. Recover the roles by
position and kind from the older RE-010-alt-action-serializers and
RE-010-alt-action-deserializers compiler records. The verifier rechecks the
original field descriptors, requires zero placeholders, writes signed
S + A − P with A = −4 and tests the full FDE extents.

All 13 bodies are withheld together during placement. A control overwrites
them with zeroes and rejects reads into any of the 13 ranges. Rules were
refined after comparison with the capture. This is target-assisted replay,
not a prospective holdout or an independent link. In particular, eight
uses depend on three formatter addresses identified by examining the node.
The other 202 do not use hand-entered destination addresses. The initial
rule of choosing the nearest other caller of the same compiler role was
insufficient, resolving 162 fields correctly, missing 43 and leaving five
without a peer. The full rules and limitations are below.

| Basis | Fields | Rule |
| --- | ---: | --- |
| Same role | 163 | Match original compiler role, kind and addend. Prefer the same containing symbol, then the same invalid_value path. For unnamed data prefer the same following role. Break ties by proximity then address and offset. |
| Jump table | 5 | Require a unique aligned read-only table where all signed offsets land at the compiled instruction offsets. |
| Variant index | 10 | Read the descriptor immediately following the Ip descriptor and verify the pointed-to text. |
| String vtable | 10 | Find the nearest 16-byte, eight-aligned Expected implementation for a string reference using the registered formatter. |
| Identifier vtable | 8 | Of the three measured formatter anchors 0x26a1530, 0x4229750 and 0x5a2ee70, require the registered code to address the text "variant identifier". Select the closest anchor and the zero-sized vtable nearest the other caller's data. The text alone is not unique. |
| JSON error | 6 | Published 236-byte visitors identify one unknown_variant specialization and the spacing to its preceding sibling. Select the nearest second member with this spacing and specialization. |
| Byte-buffer visitor | 5 | Choose the nearest published 236- or 262-byte visitor according to the decoding layout. |
| Byte visitor | 3 | Choose the nearest registered NodeIp::visit_bytes RMP body. |

The stored compiler roles include anonymous data descriptions. Matching an
address does not establish the source type, behavior or all callee bodies.
No captured program runs. No fresh Rust rebuild is claimed.

From the repository root with node #115 and the Python test dependencies:

```sh
python3 -B research/work-items/RE-006-i3911-provisional-nodeip-placement/verify.py
python3 -B -m unittest discover -s tests -p test_transport_provisional_placement_115.py -v
```
