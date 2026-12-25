# RE-011 #3917: unwind and exception records of 396 bridge windows against compiled objects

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
RE-002-node115-elf-json-struct-readers (first and second), plus 34 packets whose own `verify.py` builds the objects: their
recipe is [keep.py](keep.py), which runs that script unchanged but keeps its temporary build directories and copies the `.o`
files out (98 bridge packets with a `verify.py` were run that way; the 34 listed last in objects.json are those whose objects
pair with a window not paired before). For every `STT_FUNC` symbol of an object, each registered bridge node115 window of the
same length whose bytes are equal outside the relocation fields of that symbol is paired with it, and the CIE, the CFA
instructions of the FDE and the call-site table of the exception table are compared with the #115 records found through
`.eh_frame`. Pointer values (personality, LSDA, type table entries) are not compared.

Each record also notes the result of the bulk comparison [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md)
for the same start (`re002_bulk`, `null` where that packet has no row).

## Result

| | Windows | Bytes | Exception tables | Call sites | Equal |
| --- | ---: | ---: | ---: | ---: | ---: |
| all pairs | 396 | 411,668 | 183 | 1,700 | 396 of 396 |
| not reported by RE-002-node115-unwind-comparison | 158 | 239,576 | 90 | 1,244 | 158 of 158 |

`0x3f0e670` (682 B, RE-011-i3917-bridge-deposit-decision) is equal only with the recipe
[unwinding_callee.py](unwinding_callee.py). With the deposit-decision packet own objects its CIE, CFA instructions and
code bytes are equal, but the #115 call-site table starts with a no-landing-pad entry `[0, 368, 0, 0]` that the object
lacks (offline.log, wave 3 run). That range holds the call at `0x3f0e6a2` to the vote insert `0x368d380`, whose packet
stand-in `insert_vote` cannot unwind, so LLVM needs no entry there. unwinding_callee.py rebuilds the packet with one
possible panic added to the stand-in; `decide` keeps its code bytes (0 differing outside relocations) and its call-site
table then equals #115 (wave 3b run). Inference: in #115 `0x368d380` may unwind. The packet itself is not changed.

Waves 1 and 2 (216 pairs) include the four rmp Bridge2 readers `0x19c7de0`, `0x4c1a1e0` (19,727 B each), `0x1800330`,
`0x47d7580`, the two from the third reader `0x30f5f90`, `0x2f84690`, both JSON Bridge2 readers `0x1e75780` and
`0x40b5b20`, the block-event drain `0x51fd0d0` and the event writer `0x51cbc40`. Wave 3 adds 160 pairs from the 34
keep.py recipes (95 of them not in the bulk packet), among them the deposit report, deposit records, withdrawal JSON and
FDE-wave 4 windows. Wave 4 adds 20 pairs (14 not in the bulk packet) from three recipes: two packets whose `verify.py`
builds only with a flag (RE-001-i3917-bridge-eth-event-id-visitor `--build`, RE-011-node115-agy-bridge-batch1 `--rebuild`)
and [sweep_objects.py](sweep_objects.py), which builds the RE-001-node115-unit-sweep recipe that holds its bridge rows.
[records.json](records.json) lists all. Every pair that repeats a window of the bulk packet agrees with it.

Bridge windows on main at this commit: 471. With the bulk packet (279 bridge windows: 276 equal, 3 equal except for
end-of-object padding) and the 158 here, 437 bridge windows now have their unwind records compared. The other 34 come
from packets whose objects do not pair (mostly placed-operand relocation packets and exact-copy registrations).

[offline.log](offline.log) holds the per-directory object digests, fresh reruns of the writer recipe and of one keep.py recipe
(RE-011-i3917-bridge-event-id-buffer), each with the same digest (the other recipes were run once), both modes of ue.py and [control.py](control.py): in a copy of the drain object, one
flipped CFA byte and the first call-site action plus one are each reported unequal in exactly that field.

## Inferences and limits

- A pair means an object function with the same bytes, not necessarily the same symbol: 39 pairs are 25-byte leaf
  functions whose records are short. The pairing is by code bytes and adds no evidence for a window label.
- The #115 capture is never run (keep.py runs only the packet verify scripts, which build and compare). The test reruns the #115 side of every record (no objects needed) and checks records.json.

## Replay

```sh
p=research/work-items/RE-011-i3917-bridge-unwind-objects
python3 $p/ue.py                (no objects: #115 side of every recorded pair)
python3 $p/ue.py OBJDIR         (OBJDIR built per objects.json; W is a scratch target directory per recipe)
python3 $p/control.py OBJDIR
python3 tools/run_tests.py --only tests/test_bridge_unwind_objects_115.py
```
