# RE-005: size encoder of a map of `GossipRpcResponse` peer rows in node #115, relocation-qualified (1 FDE, 841 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=7`. No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes |
| --- | ---: | ---: | --- |
| `0x52014f0` | 841 | 793/793 | a `BTreeMap` from the address to `{count, flag}`, size pass |

- A row is written as the address variant 0, four address bytes, the flag and the count. Layout and order come from
  `RE-005-node115-bincode-fork-codec/peer-response-writers`.
- The target holds two copies of the overflow location `bincode-fork/src/enc/write.rs:78:9`, `0x64b0ef0` and `0x64a1e28`, and
  this encoder uses both. The harness gets this when the address write and the flag write are compiled in different
  codegen units. With four units the body has 810 B.
- The bodies are committed unlinked. All 3 calls reach registered windows with the expected label. The other 9 relocations are
  operands: the variant number and 4 panic locations with their GOT slots, each checked in the target. None of the 12 is placed, so
  no raw-equal claim is made.
- Attribution: the map loop is generic code of the fork, so the window is registered as vendored-crate code without first-party
  credit, like the maps of `RE-005-node115-serialization-tree-encoders`.
- Negative controls: a forwarded last field and four codegen units. Each gives
  different bytes. A corrupted body is rejected.

## Limits

- The deque loops in the harness use `take_while` with a true predicate, as in `RE-005-node115-serialization-signed-deque-encoders`. It
  changes nothing at run time and is not recovered source. The map loop is a plain `for`.
- Field names are placeholders. The `u32` encoder is a stand-in in the harness; only its call interface is modelled.
- The result depends on how rustc groups this program into seven units. It is not evidence of the original unit count.
- The deque encoders `0x5826f50` and `0x58272e0` are registered by other packets (`node115-re005-vecdeque-peer-size-encode-5826f50`,
  `node115-re008-vecdeque-item24-vec-encode-58272e0`) and not claimed here. Their functions stay in the harness as context: without `vec_deque` rustc groups the units differently and `0x52014f0` no longer matches.
- Not matched: the vector pass of the map, `0x5200490` (886 B). The harness function `vec_map` shows the current state.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-peer-row-encoders
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_peer_row_encoders_115
```
