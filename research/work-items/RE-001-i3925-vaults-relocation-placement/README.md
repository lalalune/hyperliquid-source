# RE-001 #3925 · vaults: the masked relocation fields, filled from node #115 (not applied to the registry)

- Component `vaults` (#3925). Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: 48 of the 235 vaults functions equal #115 only outside their relocation fields. Can the fields be filled so
  that the whole function is equal, with every destination checked?
- Result: 41 functions (82,156 bytes, 1,522 fields) can. **The registry is unchanged**: these 41 rows stay
  relocation-only and count as such. No gate changes.

## Method, stated plainly

The field values come from the target. This is the "placed operands" method of
[RE-005-node115-serialization-relocation-fields](../RE-005-node115-serialization-relocation-fields/README.md), whose
functions [place.py](place.py) calls. It is not a link of our own objects. What is checked:

- no byte outside a recorded field changes, and the filled function equals #115;
- every destination has the kind that the relocation type says;
- every destination is itself compared: a function with a registered window (direct or through `.got`), an address in a
  registered data window, a named dynamic import, or `_Unwind_Resume` in the PLT. The earlier packet did not ask for this;
- a call whose symbol names exactly one registered window must reach that window.

| Functions | | Why |
| --- | ---: | --- |
| filled | 41 | [comparison.json](comparison.json), [placed.bin](placed.bin) |
| `0x5b064c0` | 1 | the symbol of the call at +245 predicts `0x14cac50`, #115 calls `0x5963a10`, another copy |
| `0x3dda220` | 1 | three rows were recorded from a linked probe with section-relative addends, so their kind check fails |
| `0x5597270` `0x55976a0` `0x55983f0` | 3 | they reach functions of other components that no window compares: `0x421b2e0`; `0x421b2e0`; `0x5490660` `0x55a03c0` `0x57cbe30` |
| `0x41ca680` `0x4515ea0` | 2 | rows of the exact-copy pipeline |

## Why it is not applied

`place.py --apply` points the 41 rows at `placed.bin` and keeps the old rows as `prior_candidate`. A trial made at least six
test files of other packets fail (among them test_p01_deposit_core_115, test_p01_withdraw_gate_115 and
test_dex_registry_vault_lookup_115), because they require their own row in the registry. The open pull request 21035 teaches
packets to accept a newer row that keeps the older one. Apply this after it lands, or not at all: the change adds
no information beyond the checks above, only a higher raw-equal count.

## Limits

- Equality of a filled field is no evidence by itself. The evidence is the kind and the comparison of its destination.
- That a destination is compared does not show that it is the object the rebuild names. One of 1,539 fields had a symbol that
  made such a prediction, and it was refuted (`0x5b064c0`).

## Reproduce

```sh
P=research/work-items/RE-001-i3925-vaults-relocation-placement
python3 -B $P/place.py
python3 tools/run_tests.py --only tests/test_vaults_relocation_placement_115.py
```
