# RE-005: two encoders of 20-byte key sets in node #115, relocation-qualified (2 FDEs, 1,475 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=4`. No `-Z` or comparison flags.

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Encodes, into a vector |
| --- | ---: | ---: | --- |
| `0x542d5a0` | 698 | 674/674 | `BTreeSet` of 20-byte keys: length, then every key |
| `0x542c880` | 777 | 749/749 | an integer, then the same kind of set |

- The bodies are committed unlinked. All 5 calls reach registered windows whose labels name the expected callee. The other 8
  relocations are operands of 4 panic calls. For each, the GOT slot is the expected one, and the target's location decodes to
  `btree/navigate.rs:161:36` or `btree/navigate.rs:534:47`. None of the 13 relocations is placed, so no raw-equal claim is made.
- The two sets treat the key's result differently. `0x542d5a0` forwards it; `0x542c880` returns a new `Ok(())` and rebuilds the error.
- The windows are registered as vendored-crate code, like the map encoders of
  `RE-005-node115-serialization-tree-encoders`, without first-party credit.
- Negative controls: the other form of the key or the integer field, and 16 codegen units, each change the body size.
  A corrupted body is rejected.

## Limits

- The result depends on how rustc groups this small program into four units. It is not evidence of the original unit count.
- Type names and the error variant names are placeholders. The harness is an independent model of the bincode-fork encoder.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-address-set-encoders
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_address_set_encoders_115
```
