# RE-004-i3908-assets-rmp-serializers-wave4

Clean-room Rust reconstruction (`#![forbid(unsafe_code)]`, zero external Cargo dependencies, `rustc 1.95.0`) of **12 strictly disjoint first-party `assets` (`#3908`) `rmp_serde` `L1Map` field serializer FDEs (`3,411 B`)** in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) at **0 non-relocation byte diffs**.

## Covered FDEs (12 windows, 8 compiled shapes, 3,411 B)

- `SpotMeta::tokenToState` (`280 B`): `0x2830320`
- `SpotMeta::token_to_first_time_enabled_as_quote` (`2 x 289 B = 578 B`): `0x3d2e7f0`, `0x5aada00`
- `SpotClearinghouse::token_fees_collected` (`2 x 280 B = 560 B`): `0x3d35130`, `0x5b69840`
- `SpotClearinghouse::token_to_pending_evm_contract` (`2 x 280 B = 560 B`): `0x3d37710`, `0x5b683d0`
- `SpotClearinghouse::evm_transfer_escrows` (`2 x 286 B = 572 B`): `0x3d34b50`, `0x5b68120`
- `SpotClearinghouse::user_to_evm_to_l1_wei_remaining` (`280 B`): `0x3d32d80`
- `SpotClearinghouse::dts` (`286 B`): `0x3d34a30`
- `SpotMeta::ta2` (`295 B`): `0x5aaf650`

## Verification

```bash
python3 -O -B research/work-items/RE-004-i3908-assets-rmp-serializers-wave4/verify.py --verify --rebuild
python3 -O -B -m unittest tests/test_assets_i3908_rmp_serializers_wave4_115.py
```

## Owner and label review (2026-12-23, assets-lead)

Each serializer loads its own field-name key (`lea rax, [rip+...]` at +0x1e). The keys sit in serde field-name
blocks in .rodata, and the callers were checked (`owner.log`, made by `owner_check.py`):

- `token_to_first_time_enabled_as_quote` (0x93a296) and `ta2` (0x93a2e2) are in the `SpotMeta` block
  (`liquid_base_tokens`, `liquid_quote_tokens`, `quote_token_to_status`, `dtl`, `spots`...); 0x5aada00 and 0x5aaf650
  are called by the `SpotMeta` writer 0x5a28380. Labels now say `SpotMeta::`; component stays `assets`.
- `dts`, `evm_transfer_escrows`, `token_to_pending_evm_contract`, `token_fees_collected` are in the
  `SpotClearinghouse` block (next to `struct SpotClearinghouse`); callers are 0x3d33cc0, 0x3c13960 and the
  `SpotClearinghouse` writer 0x5aefeb0 (registered risk). SpotClearinghouse is risk-owned (34 risk windows), so
  0x3d34a30, 0x3d34b50, 0x3d37710 and 0x5b69840 are now registered under `risk` (`component` in targets.json).
- Not changed here: 0x3d2e7f0, 0x3d35130, 0x3d32d80 are registered by the abci lane (third Exchange-writer copies).
