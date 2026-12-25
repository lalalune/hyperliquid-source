# RE-012-node115-agy-transport-evmrpc-b1

Node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) standalone offline rustc 1.95.0 verification and byte-window registration for three exact relocation-qualified functions:

| Start | End | Bytes | Raw equal | Relocations | Non-reloc diffs | Component |
|---|---|---:|---:|---:|---:|---|
| `0x2aa96b0` | `0x2aa9a02` | 850 | 718 | 38 | 0 | `consensus` (closes `transport-mapped-inventory` entry) |
| `0x2aac510` | `0x2aac7ca` | 698 | 594 | 30 | 0 | `consensus` (closes `transport-mapped-inventory` entry) |
| `0x16bff00` | `0x16bff9e` | 158 | 130 | 7 | 0 | `evm-rpc` |

## Reproduce

```sh
sh research/work-items/RE-012-node115-agy-transport-evmrpc-b1/build.sh work/agy-b1
python3 -B research/work-items/RE-012-node115-agy-transport-evmrpc-b1/verify.py --check
(cd research/work-items/RE-012-node115-agy-transport-evmrpc-b1 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_transport_evmrpc_b1_115 -v
```
