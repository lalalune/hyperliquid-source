# RE-011 #3917: unwind and exception records of 216 bridge windows against compiled objects

- Component: bridge. Issue: #3917 (non-code records of the bridge windows: unwind and exception tables).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: a comparison of non-code records for registered bridge code windows. No window, credit or gate change.

## Method

[ue.py](ue.py) is the method of [RE-001-i3914-l1-shared-unwind-objects](../RE-001-i3914-l1-shared-unwind-objects/README.md)
with the component set to bridge. It reads the final codegen objects (`.o`) that the recipes in [objects.json](objects.json)
build from ten committed packets (rustc 1.95.0, `-C save-temps`):
RE-008-alt-bridge-records (four profiles), RE-010-i3917-bridge2-third-reader (units5), RE-011-i3917-bridge2-json-reader
(units12), RE-010-i3917-bridge2-json-reader (units12, feature `second`), RE-010-i3917-block-event-drain,
RE-010-i3917-bridge-event-writer, RE-002-node115-state-sequence-writers (exchange 3, exchange 10, state 6),
RE-009-node115-cid-registry-dedup-bulk-push, RE-002-node115-contract-address-overlay-reader and -json (first run) and
RE-002-node115-elf-json-struct-readers (first and second). For every `STT_FUNC` symbol of an object, each registered bridge node115 window of the
same length whose bytes are equal outside the relocation fields of that symbol is paired with it, and the CIE, the CFA
instructions of the FDE and the call-site table of the exception table are compared with the #115 records found through
`.eh_frame`. Pointer values (personality, LSDA, type table entries) are not compared.

Each record also notes the result of the bulk comparison [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md)
for the same start (`re002_bulk`, `null` where that packet has no row).

## Result

| | Windows | Bytes | Exception tables | Call sites | Equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| all pairs | 216 | 260,064 | 103 | 1,144 | 216 of 216 |
| not reported by RE-002-node115-unwind-comparison | 49 | 155,294 | 44 | 895 | 49 of 49 |

The 49 new windows include the four rmp Bridge2 readers `0x19c7de0`, `0x4c1a1e0` (19,727 B each), `0x1800330`,
`0x47d7580`, the two from the third reader `0x30f5f90`, `0x2f84690`, both JSON Bridge2 readers `0x1e75780` and
`0x40b5b20`, the block-event drain `0x51fd0d0` and the event writer `0x51cbc40`; [records.json](records.json) lists all.
The other 167 pairs repeat windows the bulk packet already reports equal, and agree with it.

Bridge windows on main at this commit: 468. With the bulk packet (279 bridge windows: 276 equal, 3 equal except for
end-of-object padding) and these 49, 328 bridge windows now have their unwind records compared. The other 140 come
from packets whose objects are not built here (mostly placed-operand relocation packets and exact-copy registrations).

[offline.log](offline.log) holds the per-directory object digests, a fresh rerun of the writer recipe with the same digest
(the other recipes were run once), both modes of ue.py and [control.py](control.py): in a copy of the drain object, one
flipped CFA byte and the first call-site action plus one are each reported unequal in exactly that field.

## Inferences and limits

- A pair means an object function with the same bytes, not necessarily the same symbol: 39 pairs are 25-byte leaf
  functions whose records are short. The pairing is by code bytes and adds no evidence for a window label.
- No program is run. The test reruns the #115 side of every record (no objects needed) and checks records.json.

## Replay

```sh
p=research/work-items/RE-011-i3917-bridge-unwind-objects
python3 $p/ue.py                (no objects: #115 side of every recorded pair)
python3 $p/ue.py OBJDIR         (OBJDIR built per objects.json; W is a scratch target directory per recipe)
python3 $p/control.py OBJDIR
python3 tools/run_tests.py --only tests/test_bridge_unwind_objects_115.py
```
