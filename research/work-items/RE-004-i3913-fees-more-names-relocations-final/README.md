# RE-004 #3913: relocation fields of the decoder windows with the type names of #115

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Method and rules: `RE-001-node115-relocation-engine/README.md`. The bodies are the ones of `RE-004-i3913-fees-more-names`.

| | |
| --- | ---: |
| windows, bytes | 12, 20,528 |
| raw-equal windows after | 12 |
| fields filled | 501 of 501 |
| predicted without reading the field, all confirmed | 130 |
| **only read from #115** | **371** |
| **of these, supported by nothing but the type of the field** | **230** |

No field is left open. The read fields hold the destination that #115 has, under the owner's decision of 2026-12-17; they are not rebuilt.
The older rows, already raw-equal with destinations read from #115 (`RE-004-node115-agy-fees-relocation-fields`, `RE-006-node115-agy-orderbook-relocation-fields`), stay as `prior_candidate`. This packet adds the compiled content behind the fields, not bytes. No owner or tag changes.

```sh
P=research/work-items/RE-004-i3913-fees-more-names-relocations-final
python3 $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_more_names_115
```
