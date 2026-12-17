# RE-005: the encoder of a borrowed `GossipRpcRequest` in node #115, relocation-qualified (1 FDE, 372 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=1`. No `-Z` or comparison flags. Four units give the same body.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes, into a vector |
| --- | ---: | ---: | --- |
| `0x2e37360` | 372 | 352/352 | `&GossipRpcRequest`: the variant number, then for variant 0 two `u64` rounds |

- It is the writing pass of `encode_to_vec` `0x232bc10`. The counting pass `0x2e374e0` is already registered.
- Variant names and order come from `RE-005-node115-transport-runtime-logic-byte-matches`.
- The body is committed unlinked. All 5 calls reach registered windows with the expected label: 2 to the `u64` varint
  `0x2935e30` and 3 to the vector growth function `0x231e050`. None is placed, so no raw-equal claim is made.
- The harness also grows vectors of other element types. Without them rustc drops the constant size and alignment
  arguments of the growth function, and the body has 332 B.
- Negative controls: forwarding the result of the integer encoder, writing the rounds in the opposite order, and the
  harness without other vectors. Each gives different bytes. A corrupted body is rejected.

## Limits

- The integer wrapper `Round` and the error variant names are placeholders. The wrapper stands for an integer encoder that
  ends in `?; Ok(())`; the target does not show where that step is written.
- The varint callee is a stand-in in the harness. Only its call interface is modelled.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-gossip-request-writer
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_gossip_request_writer_115
```
