# RE-005: five encoders of block records in node #115, relocation-qualified (5 FDEs, 1,969 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=4`. No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes, into a vector |
| --- | ---: | ---: | --- |
| `0x2702610` | 278 | 258/258 | a 32-byte hash, then two fields that are each a deque or a B-tree map |
| `0x5b56e10` | 352 | 332/332 | a vector of `{32-byte hash, shared byte vector}` |
| `0x4fb65f0` | 317 | 301/301 | shared `{signature, block, commit}`, then the shared vector of `0x5b56e10` |
| `0x4fb5fb0` | 384 | 364/364 | a slice of 0x1b0-byte `{hash, signature, block, vector of 0x5b56e10}` |
| `0x5b571f0` | 638 | 610/610 | a vector of 0x190-byte `{signature, block, vector of shared byte vectors}` |

Fields are listed in encoding order.

- The bodies are committed unlinked. Of the 26 relocations, 24 are calls that reach registered windows with the expected label,
  or `0x5b56e10` of this packet. The other 2 are calls through the GOT slot that the target's dynamic relocation binds to `memcpy`.
  None is placed, so no raw-equal claim is made.
- Attribution: `0x5b56e10` needs only generic code of the fork and is registered as vendored-crate code, without first-party
  credit. The other four encode record types of the node and are registered as first-party.
- Negative controls: a hash encoder that returns a new `Ok(())`, a flat byte vector as the block body, and one codegen unit for
  the other three. Each gives different bytes. A corrupted body is rejected.

## Limits

- Type and field names are placeholders. Field meanings such as "commit" come from the labels of the registered callees.
- The signature, block, commit, map and deque encoders are stand-ins in the harness. Only their call interface is modelled.
- The result depends on how rustc groups this small program into four units. It is not evidence of the original unit count.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-block-record-writers
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_block_record_writers_115
```
