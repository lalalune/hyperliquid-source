# RE-004 #3913: relocation fields of the fees windows with the panic Locations of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Method and rules: `RE-001-node115-relocation-engine/README.md`. The bodies are the ones of `RE-004-i3913-fees-right-locations`.

## Result

| | |
| --- | ---: |
| windows, bytes | 35, 64,980 |
| raw-equal windows after | 35 |
| fields filled | 1,074 of 1,074 |
| predicted without reading the field, all confirmed | 334 |
| **only read from #115** | **740** |
| of these, compiled constant or jump table is what #115 has there | 311 |
| **of these, supported by nothing but the type of the field** | **429** |

No field is left open and no prediction is refuted. The 740 read fields hold the destination that #115 has, under the owner's decision of 2026-12-17; they are not rebuilt.
The rows replace rows of `RE-004-i3913-fees-relocations-final` and, for the three stake gates, of `RE-004-node115-fees-stake-gate`; the older rows stay as `prior_candidate`. No owner or tag changes.

| read fields also supported by | fields | | destination | fields |
| --- | ---: | --- | --- | ---: |
| constant | 293 | | .data | 75 |
| nothing else | 429 | | .data.rel.ro | 184 |
| table | 18 | | .rodata | 239 |
|  |  | | function | 246 |
|  |  | | got function | 270 |
|  |  | | got import | 18 |
|  |  | | jump table | 18 |
|  |  | | plt | 24 |

The body of 0x3c17390 needs no LLVM option, unlike the first version of this file said (see the other packet).

## Reproduce

```sh
P=research/work-items/RE-004-i3913-fees-right-locations-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_right_locations_115
```
