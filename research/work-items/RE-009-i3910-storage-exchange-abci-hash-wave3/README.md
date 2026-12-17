# RE-009-i3910-storage-exchange-abci-hash-wave3

Deterministic zero-dependency `rustc 1.95.0` clean-room `.text` byte-match packet for the 3 previously unregistered first-party Linux x86-64 node `#115` `storage` `Exchange::abci_hash` `.eh_frame` FDEs (`3 x 2,491 B = +7,473 B`, `7,083 / 7,473 B` raw-equal, `0` non-relocation differences, `0` external crates).

## Target

- Binary: `artifacts/node/115/hl-node` (`105,896,032 B`)
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`

## Matched Node `#115` `.eh_frame` FDEs

| Window ID | Start | End | Size | Relocs | Unmasked Diffs | Description |
|---|---:|---:|---:|---:|---:|---|
| `node115-fp-i3910-storage-exchange-abci-hash-269a1b0` | `0x269a1b0` | `0x269ab6b` | `2,491 B` | `35` | `0` | `Exchange<NoopAux>::abci_hash` (CGU 1) |
| `node115-fp-i3910-storage-exchange-abci-hash-live-4e34320` | `0x4e34320` | `0x4e34cdb` | `2,491 B` | `35` | `0` | `Exchange<LiveAux>::abci_hash` (`+0xb70` Aux) |
| `node115-fp-i3910-storage-exchange-abci-hash-4e34ce0` | `0x4e34ce0` | `0x4e3569b` | `2,491 B` | `35` | `0` | `Exchange<NoopAux>::abci_hash` (CGU 2) |

## Verification

```bash
python3 research/work-items/RE-009-i3910-storage-exchange-abci-hash-wave3/rebuild.py --rebuild --double-build --self-test
python3 -m unittest tests/test_storage_exchange_abci_hash_wave3_115.py
```
