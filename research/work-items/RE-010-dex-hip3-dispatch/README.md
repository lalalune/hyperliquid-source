# RE-010 #3920 · MainOrHip3 JSON cleanup and reader control flow

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new dex-registry window. Three additional full FDE comparisons
fail byte qualification and remain open. No change to any gate.

## Dispatch

The 822-byte FDE at 0x2bc2ec0..0x2bc31f6 (exclusive) calls the Main
reader at 0x1e0e260 and Hip3 reader at 0x1e14ba0. Relative fields
+325 and +387 in the matching STT_FUNC name those variant readers.
FDE 0x1187dd4, CIE 0x103d604, LSDA 0x26aea0. Raw 714/822, all 710
bytes outside 28 four-byte ELF RELA fields equal. Recorded placements
reproduce every byte. CFI and LSDA checks pass. Each omitted field
breaks qualification, as does an entry mutation. Flipping a byte in
+369, +387 or +789 still passes masking but fails placement.

The [other dispatcher](../RE-010-dex-hip3-json/) at 0x449f8d0
differs outside relocations at exactly +781. Its cleanup instruction
loads the word at rsp+0x150 into rdi and calls 0x44e1540. Here the
instruction at 0x2bc31cc passes the address of that slot to 0x2c97880.
Leaving out the Error drop consumer yields the load form. Taking the
address of drop_in_place of serde_json::Error yields the LEA form.
This distinguishes two noninterchangeable compiled bodies. The consumer
is a compiler probe and the original crate graph remains unknown.

[census.py](census.py) checks the four Main and six Hip3 field descriptor
entries at 0x644cae0 and 0x644cb20, two source locations, the expected
description, method at 0x6420058+24, GOT references, memcpy and the
resume PLT stub. Eight connected helpers qualify locally, including
the 6,773-byte Main branch. Four extents differ in this build at
0x1d75420, 0x1d77b20, 0x2c96420 and 0x2c97880. The fifth gap is
the Hip3 branch below. No helper registrations.

## Three unresolved readers

All use CIE 0x103d604. Addresses are ELF VAs and ends are exclusive.

| Interval | Caller and rel32 offset | FDE / LSDA | Raw | Differences outside fields |
|---|---|---|---:|---:|
| 0x1e14ba0..0x1e16bf9 | 0x2bc2ec0 +387 | 0x10bef28 / 0x1d02a0 | 7060/8281 | 576 |
| 0x1c31270..0x1c34292 | 0x17b9270 +268 | 0x10a40b0 / 0x1be8f8 | 9765/12322 | 1893 |
| 0x4ae7bd0..0x4aeabf2 | 0x4790bd0 +268 | 0x12e35a8 / 0x365c0c | 9766/12322 | 1892 |

[replay.py](replay.py) preserves those negative comparisons before a
separate control-flow diagnostic. It pairs entry instructions, jump-table
targets by index, and landing pads via matched calls and LSDA ranges.
It follows direct unconditional transfers to their destinations. It pairs
conditional jumps by condition and successors, allowing je and jne to
exchange taken and fallthrough edges. It checks the remaining instructions
byte for byte except for the final four bytes at actual object relocation
sites. All joins must agree in both directions. The only instructions
outside this pairing and the direct jumps are alignment NOPs.
Controls reject a changed entry, out-of-range switch destination and
removed landing pads.

* JSON pairs 1,350 instructions and follows 98 direct jumps on each side.
  The 29-entry table starts at 0x5cfb44. There are 74 call-site ranges
  and 36 landing pads. Object +0x19df maps to target +0x1a4a.
* Each MessagePack comparison pairs 2,078 instructions and follows 151
  direct jumps on each side. Five tables total 504 entries at 0x5be2d8
  and 0x8ae3e8 respectively. Each has 57 call-site ranges and 29 landing
  pads. Object +0x2f0 maps to +0x875. The inverted branch is +0x4c2
  versus +0x487. The same compiled body serves both diagnostics.
  Of 175 fields, 131 resolve to different bases between targets. The
  visit_seq edge at +5309 selects [0x1865570](../RE-010-dex-hip3-low/)
  and [0x48398b0](../RE-010-dex-hip3-visitor/) respectively.

These are structural constraints on block ordering. The diagnostic
records target-derived bases for all fields. It does not independently
qualify the referents, prove that the indirect jumps select the same
runtime indices, compare all unwind metadata or establish semantic or
byte identity. No branches are masked in the raw comparisons. Reproducing
the original block placement and validating the distinct bindings remain
necessary.

## Reproduce

From the repository root on Linux x86-64 with pyelftools 0.33 and Capstone
5.0.7

~~~sh
p=research/work-items/RE-010-dex-hip3-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-dispatch.log
cmp "$p/offline.log" work/dex-hip3-dispatch.log
objdump -d -Mintel --start-address=0x2bc2ec0 --stop-address=0x2bc31f6 artifacts/node/115/hl-node
~~~

The driver copies the MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
tree 57e91ce9b22f80b660fb485142bc06f693b09b9b, retaining its model
limitations. Select local serde_json 1.0.152 with its remapped source
path and add the single consumer described above. Use Rust 1.95.0,
locked offline Cargo, five jobs, release overflow checks, ThinLTO, v0
symbols, save-temps, import limit 70 and 24 alt_state_decode codegen units.
No captured executable runs. [bodies.bin](bodies.bin) contains only the
unlinked dispatcher. [census.json](census.json), [flow.json](flow.json)
and [offline.log](offline.log) retain raw comparison results, symbols,
edge pairs and controls. Canonical module suffixes apply only to reports.

## Scope replay blocker

The focused scope test failed on bc3e54805f before adding either new
window. In 6d22a9c063 four TWAP cancel parents became registered under
orderbook. Traversal stops at registered parents, so these previously
reachable children disappeared from the live walk.

| Child | Parent |
| --- | --- |
| 0x5a17dd0 | 0x5a10db0 |
| 0x5a18190 | 0x5a110a0 |
| 0x5a18550 | 0x5a11390 |
| 0x5a18840 | 0x5a11680 |

The existing assets check in the scope verifier now also handles these
four pairs. Require the expected first-party owner and parent FDE end,
the parent edge, all five original callers of each child and the pinned
child end, names and strings. The original capture and gates are unchanged.
The live replay passed. All 31 local mutations were rejected, including
wrong parent owner, dependency or extent, a lost parent edge and an extra
caller from the registered assets sweep for each of the four children.

~~~sh
python3 -B research/work-items/RE-007-node115-dex-registry-scope-closure/verify.py
python3 -B tools/run_tests.py --only test_dex_registry_scope_closure_115.py
~~~
