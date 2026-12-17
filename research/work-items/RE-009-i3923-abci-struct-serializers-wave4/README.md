# RE-009: Node #115 `abci` Multi-CGU Struct MessagePack Serializers (Wave 4)

- **Issue:** `#3923` (`abci`, Stream S3)
- **Target binary:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu --crate-type=lib -C opt-level=3 -C overflow-checks=true -C codegen-units=1` (zero external Cargo dependencies, `#![forbid(unsafe_code)]`, deterministic double-build verified)

## Scope & Results

Reconstructs **13 previously uncompared first-party `abci` `.text` FDEs (`6,488 B`)** across 7 multi-CGU `rmp_serde` struct serializer families with **0 non-relocation byte differences** and **0 overlaps** against the sharded `research/byte-windows/*.json` registry:

| Family | FDE size | Copies | Total B | Relocs/FDE | Semantics |
|---|---:|---:|---:|---:|---|
| `tracker_empty_s64` | 583 B | 2 | 1,166 B | 11 | 3-field tracker (`name: String`, `hsc: []`, `i: L1Map` stride `0x40`) |
| `tracker_empty_s272` | 597 B | 2 | 1,194 B | 11 | 3-field tracker (`name: String`, `hsc: []`, `i: L1Map` stride `0x110`) |
| `tracker_with_hsc_s136` | 645 B | 2 | 1,290 B | 11 | 3-field tracker (`name: String`, `hsc: ref`, `i: L1Map` stride `0x88`) |
| `risk_free_rate_222` | 222 B | 2 | 444 B | 5 | 1-field wrapper (`risk_free_rate`) |
| `multisig_419` | 419 B | 2 | 838 B | 5 | 1-field `L1Map` wrapper (`user_to_multi_sig_signers` stride `0x38`) |
| `addr_to_txs_516` | 516 B | 2 | 1,032 B | 8 | 2-field struct (`address_to_txs` `L1Map` stride `0x30`, `len: u64`) |
| `spot_to_range_524` | 524 B | 1 | 524 B | 8 | 2-field struct (`spot_to_range` `L1Map` stride `0x28`, `ensure_order_bucket_guard`) |

## Reproduce

```bash
python3 -O research/work-items/RE-009-i3923-abci-struct-serializers-wave4/verify.py --verify --rebuild
python3 -O -m unittest tests.test_abci_i3923_struct_serializers_wave4_115 -v
(cd research/work-items/RE-009-i3923-abci-struct-serializers-wave4 && sha256sum -c MANIFEST.sha256)
```
