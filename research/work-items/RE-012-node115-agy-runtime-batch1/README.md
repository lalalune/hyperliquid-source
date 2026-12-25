# RE-012 · Node #115 `node-runtime` Batch 1 (quorum policies & home-node signer lookup)

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and clean-room Rust 1.95.0 reconstruction only; the captured binary is never executed.

## Result

Three complete `.eh_frame` FDEs in `node-runtime` (2,333 B total; 2,225 non-relocation bytes, 0 differences outside
4-byte PC-relative relocation fields, 1-to-1 destination pairing, equal LSDA call-site tables, deterministic offline
double-build):

| Target FDE | Bytes | Fixed | Relocs | LSDA | Role |
| --- | ---: | ---: | ---: | --- | --- |
| `0x14c4570..0x14c4741` | 465 | 437 | 7 | equal | `connections/quorum.rs`: 2-signer `BTreeSet<[u8; 20]>` quorum policy builder `(1, 1)` |
| `0x14c4020..0x14c4567` | 1,351 | 1,287 | 16 | equal | `connections/quorum.rs`: 5-signer `BTreeSet<[u8; 20]>` quorum policy builder `(1, 1)` |
| `0x3ced0f0..0x3ced2f5` | 517 | 501 | 4 | equal | `home_node.rs`: `L1Map<[u8; 20], ValidatorProfile>` signer lookup with `L1Error` (`0x95`) drop |

## Reproduce

```sh
(cd research/work-items/RE-012-node115-agy-runtime-batch1 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-012-node115-agy-runtime-batch1/verify.py --build /tmp/agy-b1 --check
python3 -B -m unittest tests.test_agy_runtime_batch1_115 -v
```
