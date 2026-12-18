# RE-001 node #115: serde_json SeqMap duplicate-key visitors (#3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

Seven complete `.eh_frame` functions of #115 (7,153 bytes, 6,396 raw-equal before relocation) equal post-ThinLTO
bodies of `Pairs::visit_seq`, the visitor of the duplicate-rejecting map `SeqMap<K, V>` (an `IndexMap` read
from a sequence of pairs; a repeated key fails with the error text `duplicate key`). Every byte outside the recorded
relocation fields is equal. All seven were unregistered at the time of the census. A further match of the same build, 0x2b53380 (1,136 bytes),
was registered on main by harness-rematch-05 before this packet landed and is left there.

| Start | Bytes | Reader |
|---|---:|---|
| 0x2b4c3b0 | 957 | serde_json pair sequence |
| 0x2b514c0 | 1,215 | serde_json pair sequence |
| 0x2b56250 | 1,240 | rmp_serde bin bytes as a sequence |
| 0x2b56ae0 | 981 | serde_json pair sequence |
| 0x2b57d40 | 827 | serde_json pair sequence |
| 0x2b5af20 | 952 | serde_json pair sequence |
| 0x2b5fbb0 | 981 | serde_json pair sequence |

## What made them match

* Observation: in #115 the JSON visitors call `IndexMap::hash` out of line (0x2b6e540, one SipHash body for 20-byte keys
  with many callers). A build that instantiates the JSON readers in the binary crate inlines that call into the visitor
  and does not match (for example the `SeqMap<Address, NonceSetDe>` reader 0x2b4e850).
* Change: the JSON entry points (`serde_json::from_str` and `from_slice` behind `inline(never)` wrappers, 30
  record types that hold a `SeqMap`) live in a new module `jsonx` of the library crate (`harness/l/src/jsonx.rs`).
  The generic instances are then created in the library crate, `IndexMap::hash` lands in a different codegen unit and
  stays a call. The rest of the library is the one of `RE-008-alt-spot-evm-outcome`; the binary crate and hashbrown
  `allocator-api2` setting are those of `RE-001-node115-foundation-seqmap-bin-visitors`, plus serde_json 1.0.154.
* Inference: #115 created these instances in the crate that defines `SeqMap` and the state records, not in a
  downstream crate.
* Unknown: the key and value types are stand-ins of the library; they fix layout, not the original names.

## Not matched (negative results)

0x2b4e850 (`SeqMap<Address, NonceSetDe>`, 970 bytes): even with the library-crate instances, our closest body
(0.63 similar) still inlines the hash. The other duplicate-key visitors on the foundation-p05 list stay open.
The same build matched 128 further unregistered functions; they are registered by the neighbouring packet
`RE-001-node115-foundation-json-harness-neighbours`.

## Reproduction

```sh
bash research/work-items/RE-001-node115-foundation-seqmap-json-visitors/build.sh OUT
python3 research/work-items/RE-001-node115-foundation-seqmap-json-visitors/verify.py --rebuild OUT/objects --self-test
python3 -m unittest tests.test_foundation_seqmap_json_visitors_115
```

`offline.log` holds two clean `--offline --locked` builds (identical object digests), both verifications, the
negative controls (6 rejected) and `overlaps.py` (empty).
