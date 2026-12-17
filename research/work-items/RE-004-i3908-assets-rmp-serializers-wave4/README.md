# RE-004-i3908-assets-rmp-serializers-wave4

Clean-room Rust reconstruction (`#![forbid(unsafe_code)]`, zero external Cargo dependencies, `rustc 1.95.0`) of **12 strictly disjoint first-party `assets` (`#3908`) `rmp_serde` `L1Map` field serializer FDEs (`3,411 B`)** in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) at **0 non-relocation byte diffs**.

## Covered FDEs (12 windows, 8 compiled shapes, 3,411 B)

- `SpotMeta::tokenToState` (`280 B`): `0x2830320`
- `SpotClearinghouse::token_to_first_time_enabled_as_quote` (`2 x 289 B = 578 B`): `0x3d2e7f0`, `0x5aada00`
- `SpotClearinghouse::token_fees_collected` (`2 x 280 B = 560 B`): `0x3d35130`, `0x5b69840`
- `SpotClearinghouse::token_to_pending_evm_contract` (`2 x 280 B = 560 B`): `0x3d37710`, `0x5b683d0`
- `SpotClearinghouse::evm_transfer_escrows` (`2 x 286 B = 572 B`): `0x3d34b50`, `0x5b68120`
- `SpotClearinghouse::user_to_evm_to_l1_wei_remaining` (`280 B`): `0x3d32d80`
- `SpotClearinghouse::dts` (`286 B`): `0x3d34a30`
- `SpotClearinghouse::ta2` (`295 B`): `0x5aaf650`

## Verification

```bash
python3 -O -B research/work-items/RE-004-i3908-assets-rmp-serializers-wave4/verify.py --verify --rebuild
python3 -O -B -m unittest tests/test_assets_i3908_rmp_serializers_wave4_115.py
```
