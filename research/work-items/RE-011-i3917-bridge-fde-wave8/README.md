# RE-011-i3917-bridge-fde-wave8

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2) ThinLTO reconstruction and strict zero-peeking relocation placement for 6 previously unregistered first-party `bridge` (`#3917`) FDEs (`+19,749 B`) in Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

1. `0x34c8cd0..0x34ca290` (`5,568 B`): `btree::node::Handle::insert_recursing` for `BTreeMap<EthEventId, DepositVotes72>` (bridge deposit vote tracker insertion/node split).
2. `0x34e97b0..0x34eab8e` (`5,086 B`): `btree::node::Handle::insert_recursing` for `BTreeMap<WithdrawalKey, VotesUnit>` (bridge withdrawal vote tracker insertion/node split; calls registered `node115-i3917-bridge-map-removal-34a6ad0`).
3. `0x34f1740..0x34f2b05` (`5,061 B`): `btree::node::Handle::insert_recursing` for `BTreeMap<WithdrawalKey, VotesSig>` (bridge withdrawal signature tracker insertion/node split; calls registered `node115-fde-comptwin-34a6790` and `node115-i3917-bridge-map-removal-34a76d0`).
4. `0x4d1f5f0..0x4d20329` (`3,385 B`): `btree::remove::Handle::fix_node_through_parent` for `BTreeMap<EthEventId, DepositVotes72>` (rebalance path reached from Wave 5 `node115-i3917-bridge-w5-4de0010`).
5. `0x57f2610..0x57f2826` (`534 B`, 100.00% raw-equal): `VecDeque<Elem80>::pop_front_if_expired` (bridge delayed queue expiration pop with `chrono = "=0.4.38"` saturating `NaiveDateTime::MAX`).
6. `0x4c2cf60..0x4c2cfd3` (`115 B`, 100.00% raw-equal): `core::ptr::drop_in_place<(EthEventId, DepositVotes72)>` (direct callee of `0x4d1f5f0`).

## Verification

Run from repository root:

```bash
python3 -O -B research/work-items/RE-011-i3917-bridge-fde-wave8/verify.py --double-build --test-rust
python3 -O -B -m unittest tests/test_bridge_i3917_fde_wave8_115.py
```

All relocation predictions are strictly zero-peeking (pure ELF `.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` and unique `R_X86_64_RELATIVE` slots mapped from disjoint registered `research/byte-windows/` witnesses loaded via `byte_progress.load_registry(ROOT)`, unique `.rodata` `NaiveDateTime::MAX`, and disjoint registered direct callees). Non-unique CGU-local `Location` and assertion-string `R_X86_64_PC32` relocations are retained as surviving relocations with integer `kind`/`addend`/`width`.
