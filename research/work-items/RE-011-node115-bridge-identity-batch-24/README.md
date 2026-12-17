# Node #115 bridge identity batch 24 (`prune`, `SmallMap::retain`, `has_bridge_quorum`, `EpochSet<Members>::check_range`)

Target artifact: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Summary

Adds `SmallMap::retain` in `src/bridge/src/small_map.rs` and compiles a
zero-registry (`0` `crates.io` entries in `Cargo.lock`) `rustc 1.95.0`
ThinLTO probe matching **13 previously unregistered node #115 `.eh_frame` FDEs
(`+10,005 B` total, `9,689 / 9,689` non-relocation bytes = 100.00%, `79/79`
relocations verified and omission-tested, `397/397` single-byte flip controls
rejected)**:

| Start | Size | Non-reloc | Relocs | Flips | Role |
|---|---:|---:|---:|---:|---|
| `0x44d7860` | 688 B | 676/676 | 3 | 30 | `Bridge2::prune` |
| `0x3cea1d0` | 874 B | 842/842 | 8 | 30 | `bridge::small_map::SmallMap<EthKey, FinishedDeposit>::retain` |
| `0x3cea540` | 954 B | 922/922 | 8 | 31 | `bridge::small_map::SmallMap<WithdrawKey, BridgeTime>::retain` |
| `0x422e0f0` | 387 B | 379/379 | 2 | 32 | `has_bridge_quorum` (strict 2/3 stake quorum over validator `SmallMap`) |
| `0x35ab4e0` | 2,426 B | 2,330/2,330 | 24 | 30 | `btree::remove::Handle::remove_leaf_kv` (`EthKey`, `FinishedDeposit`) |
| `0x3dd16a0` | 769 B | 713/713 | 14 | 28 | `Vec<(EthKey, FinishedDeposit)>::from_iter(btree_map::IntoIter)` |
| `0x35c11e0` | 696 B | 680/680 | 4 | 32 | `btree::navigate::NodeRef::lower_bound` (`EthKey`, `FinishedDeposit`) + jump table `0x797c9c` |
| `0x35c0820` | 486 B | 470/470 | 4 | 30 | `btree::navigate::NodeRef::lower_bound` (`WithdrawKey`, `BridgeTime`) + jump table `0x797c4c` |
| `0x3878410` | 530 B | 526/526 | 1 | 31 | `btree_map::ExtractIf::next` (`EthKey`, `FinishedDeposit`) |
| `0x3877fa0` | 530 B | 526/526 | 1 | 31 | `btree_map::ExtractIf::next` (`WithdrawKey`, `BridgeTime`) |
| `0x454ec90` | 531 B | 519/519 | 3 | 30 | `VecDeque<(EthKey, FinishedDeposit)>::retain_mut` |
| `0x454fe50` | 520 B | 508/508 | 3 | 31 | `VecDeque<(WithdrawKey, BridgeTime)>::retain_mut` |
| `0x364cc80` | 614 B | 598/598 | 4 | 31 | `EpochSet<Members>::check_range` (`--profile cgu2`) |

## Verification

- `python3 research/work-items/RE-011-node115-bridge-identity-batch-24/verify.py`
  compiles both `--release` (`codegen-units = 16`, `lto = "thin"`) and
  `--profile cgu2` (`codegen-units = 2`, `lto = "thin"`) offline under an
  isolated `CARGO_HOME`, walks every `R_X86_64_PLT32` call, `R_X86_64_GOTPCREL*`
  slot against `.rela.dyn`/`.dynsym`, `.rodata` literal, `.data.rel.ro`
  `Location` (including path string), and `.rodata` jump table, and verifies
  `bodies.bin`, `records.json`, `79/79` omission controls, and `397/397`
  single-byte flip controls.
- `python3 -m unittest tests.test_bridge_identity_batch_24_115` verifies the
  manifest hashes, recorded body comparisons, and negative controls.
- `CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml`
  verifies `SmallMap::retain` unit tests (`Flat`, `Tree`, and tree-to-flat
  flattening) and the full `bridge` crate test suite.
