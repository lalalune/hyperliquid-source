# L1Map writer with 24-byte pairs, pretty JSON (0x2d56d70)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: 3923 (abci part list abci-p02); component `foundation`, because `L1Map` is a `base` type (as the registered twin 0x2d563d0).

## Observations

- 0x2d56d70 (210 B) has the code of the registered `L1Map<K, V>::serialize` 0x2d563d0 (RE-010-i3912-direct-action-serializers) except the pair stride: 24 bytes instead of 72. It builds the nine-word ring/tree iterator and calls the pretty-JSON `collect_seq` 0x2544940, which RE-002-i3929-json-collect-seq-p10 registers with 24-byte stand-in pairs.
- The harness is the RE-010 direct-serializers harness plus two structs with an `L1Map<u64, (u64, u64)>` field, written with `to_vec_pretty`, so the map writer has two callers. The rebuild gives a 210-byte body equal to 0x2d56d70 outside relocation fields, 206 of 210 bytes raw-equal (offline.log).

## Not established

- The key and value types are stand-ins of the right size. The pair types of the node are not known here, and the one call (to 0x2544940) does not reach a callee this build compiles equal.
- The two #115 callers (0x274cf60, 0x2759eb0) are not part of this packet.
- Operands are compared by destination. No linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 research/work-items/RE-009-i3923-foundation-l1map-pair24-json-115/verify.py --rebuild --self-test
python3 tools/run_tests.py --only test_foundation_l1map_pair24_json_115.py
```
