# RE-007 #3916 · Four upper Debug bodies in the Stream E2 census

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline base `dba82df53ca269e66e579898747a55ef5c6aa3d6`.

The original 36-body verifier stopped on a counted unwind packet.
Serialization unwind waves 1, 2 and 3 contain 48, 51 and 13 entries.
The DEX unwind packet contains 257. All four expose ranges in
`rows`. Traversing them with their counts enforced exposed a second
failure at 0x50d8a20 in [the original output](verification.log).

The later [PriorityRate and Decibps probe](../../RE-001-node115-l1shared-high-rates/README.md)
owns the source bytes for these four Wave 5 entries. Recompiling the
Stream E2 Rust probe yields the same relocatable bodies at all four
addresses. Each pair has the same eight four-byte relocation fields.

| Start | Bytes | Compiler SHA-256 |
| --- | ---: | --- |
| 0x50d8a20 | 296 | f5ce5f6beac274c063025efcae9e72b4b971350f17694df31e6de743ab64932a |
| 0x51f5840 | 293 | 347f35c2b89089a02371828ee48939ae61e4b609fa4698dbdf4172f486aa1170 |
| 0x53d4ce0 | 296 | 6f28dc6bd79659bdc5dc89f355cd4b68fbed9f54e1fd9386bb201c1a69a013f9 |
| 0x5960b20 | 293 | a61c5fc0f34cdd580a92c184af1a751d4bd616637f776540ce52621c153fd298 |

Equal outer bodies do not establish the formatter's integer width.
The peer's linked calls establish 32 bits for PriorityRate and 64 for
Decibps. The earlier probe's u64 field and longer rodata anchor stay
visible. At 0x51f5840 the effective name length is 12 bytes.

The overlap check now reads the registry shards and accepts the four
reports only with the live source, original compiler body, relocation
list, owner, target and both peer file pins. The tests corrupt each
binding separately and retain partial range and bad count controls.
No new registration, field resolution or component credit. No captured
execution.

```sh
p=research/work-items/RE-007-node115-stream-e2-debug-byte-matches
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest -v tests/test_stream_e2_debug_byte_matches_115.py tests/test_l1_shared_high_rates_115.py
(cd "$p/high-rate-replay" && sha256sum -c MANIFEST.sha256)
```
