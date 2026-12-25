# RE-004 #3913: the relocation fields of 71 library functions that fees instantiates

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Component: fees. No owner, denominator or gate changes. Method and rules: `RE-001-node115-relocation-engine/README.md`.

The windows are core, alloc, std, indexmap, rayon, serde, serde_json and rmp-serde code compiled for fee types: drops, map insertion,
readers, writers and the parallel fee scale search.
All were equal to #115 outside
their fields before; this packet changes nothing but fields.

| | |
| --- | ---: |
| windows, bytes | 71, 65,171 |
| raw-equal windows after | 71 |
| fields filled | 841 |
| **predicted without reading the field, all confirmed** | **56** |
| **only read from #115** | **785** |
| of the read fields: compiled constant found at the destination | 7 |
| of the read fields: supported by a body, another instance or a jump table | 15 |
| of the read fields: nothing but type and range | 763 |
| left open | 0 |

**This is weak evidence about the callees.** A read field is not rebuilt: its destination comes from #115 under the owner's decision of
2026-12-17. For 763 of 841 fields nothing else supports the destination, so the raw equality of these windows shows their code and
extents, not that they call the functions that the source names. The older records mostly keep only a symbol name. The
rows that these replaced were read too: where one holds a constant in a form the engine can compare, #115 has it.

## Left out

Seven fees windows are registered as the compiled body of another window, and their own evidence names callees or data that differ:
0x2923ef0, 0x4227fe0, 0x5b07dc0, 0x465f420, 0x18a1370, 0x1daed20, 0x31375b0. Filling them would hide a known mismatch. They need a body
compiled for their own type. `RE-004-node115-agy-fees-relocation-fields` has since filled the first three from #115; that does not settle their
callees.

```sh
P=research/work-items/RE-004-i3913-fees-library-relocations-final
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_library_relocations_115
```

[offline.log](offline.log) is the output of the first command.
