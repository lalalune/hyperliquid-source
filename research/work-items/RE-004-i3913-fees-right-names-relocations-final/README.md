# RE-004 #3913: relocation fields of the decoder windows with the type names of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Method and rules: `RE-001-node115-relocation-engine/README.md`. The bodies are the ones of `RE-004-i3913-fees-right-names`.

| | |
| --- | ---: |
| windows, bytes | 10, 5,660 |
| raw-equal windows after | 10 |
| fields filled | 125 of 125 |
| predicted without reading the field, all confirmed | 33 |
| **only read from #115** | **92** |
| **of these, supported by nothing but the type of the field** | **53** |

No field is left open. The read fields hold the destination that #115 has, under the owner's decision of 2026-12-17; they are not rebuilt.
The older rows stay as `prior_candidate`. No owner or tag changes.

```sh
P=research/work-items/RE-004-i3913-fees-right-names-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_right_names_115
```
