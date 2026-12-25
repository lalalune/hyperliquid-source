# RE-004 #3913: relocation fields of the spot fill writer `0x3c10000`

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Method and rules: `RE-001-node115-relocation-engine/README.md`. The body is the one of `RE-004-i3913-fees-spot-volume`.

| | |
| --- | ---: |
| windows, bytes | 1, 4,750 |
| raw-equal windows after | 1 |
| fields filled | 66 of 66 |
| predicted without reading the field, all confirmed | 14 |
| **only read from #115** | **52** |
| of these, the compiled constant is at the destination | 13 |
| **of these, supported by nothing but the type of the field** | **39** |

No field is left open. The read fields hold the destination that #115 has, under the owner's decision of 2026-12-17; they are not rebuilt.
The compiled row stays as `prior_candidate`. No owner or gate changes.

```sh
P=research/work-items/RE-004-i3913-fees-spot-volume-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_spot_volume_115
```
