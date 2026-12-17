# RE-009-i3923-abci-rmp-serde-wave9

Clean-room Rust 1.95.0 reconstruction of **21** previously uncompared first-party Linux x86-64 Node #115 `abci` (`#3923`) `<T as serde::Serialize>::serialize` FDEs (**`+11,752 B`**, **`10,865 / 11,752 B = 92.45%` raw-equal**, **`240` relocations**, **`0` non-relocation diffs**) across **16** clean-room struct templates.

## Target

- Artifact: `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `abci` (issue `#3923`)
- Toolchain: `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`
- Dependencies (offline `--locked`, `#![forbid(unsafe_code)]`):
  - `base_l1map` (local path crate mirroring Node #115's `base/src/l1_map` crate boundary, which yields `cmp [r14+0xb], 1; jne` for cross-crate `abci` serializers, paired with same-crate `LocalL1Map` yielding `cmp [r14+0xb], 0; je` for intra-crate `abci` serializers)
  - `rmp-serde = "=1.3.0"`, `rmp = "=0.8.15"`, `serde = "=1.0.228"`, `tikv-jemallocator = "=0.6.0"`

## Reconstructed Windows (21 FDEs, 16 Templates, +11,752 B)

| VA | Size | Template | Relocs | Raw-Equal | Non-Reloc Diffs |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x275ce30` | 897 B | `S897` (`prune_bucket_guard/at2/active/hc`, copy 1) | 16 | 833 B | 0 |
| `0x518c8d0` | 897 B | `S897` (`prune_bucket_guard/at2/active/hc`, copy 2) | 16 | 833 B | 0 |
| `0x2d21860` | 781 B | `Local781` (`v/m/b`, copy 1) | 13 | 729 B | 0 |
| `0x5a03320` | 781 B | `S781` (`v/m/b`, copy 2) | 13 | 729 B | 0 |
| `0x276b8a0` | 767 B | `S767` (`epoch_states/active_epoch/cur_epoch_state`, copy 1) | 18 | 695 B | 0 |
| `0x51a77c0` | 767 B | `S767` (`epoch_states/active_epoch/cur_epoch_state`, copy 2) | 18 | 695 B | 0 |
| `0x2d293a0` | 766 B | `Local766` (`running_heap/user_to_id_to_state/waiting`, copy 1) | 11 | 722 B | 0 |
| `0x5a0cae0` | 766 B | `S766` (`running_heap/user_to_id_to_state/waiting`, copy 2) | 11 | 722 B | 0 |
| `0x2d1f980` | 524 B | `Local524` (`spot_to_range/ensure_order_bucket_guard`) | 8 | 492 B | 0 |
| `0x5aeb0f0` | 519 B | `S519` (`initial_round/round_to_val` stride 80) | 8 | 487 B | 0 |
| `0x4d74d40` | 511 B | `S511` (`epoch_values/current/period/n_keep/current_round`, stride 80) | 17 | 443 B | 0 |
| `0x4d748f0` | 508 B | `S508` (`epoch_values/current/period/n_keep/current_round`, stride 32) | 17 | 440 B | 0 |
| `0x5aeade0` | 499 B | `S499` (`initial_round/round_to_val` stride 32) | 8 | 467 B | 0 |
| `0x5363e30` | 434 B | `S434` (`user_to_staking_link2` stride 41) | 5 | 414 B | 0 |
| `0x547d200` | 431 B | `S431` (`ntt` stride 152) | 5 | 411 B | 0 |
| `0x29a08e0` | 353 B | `S353` (`OracleKindMap/OracleKind`, copy 1) | 12 | 305 B | 0 |
| `0x517ec20` | 353 B | `S353` (`OracleKindMap/OracleKind`, copy 2) | 12 | 305 B | 0 |
| `0x2bbb8d0` | 323 B | `S323` (`e/er skip_serializing_if`, copy 1) | 8 | 291 B | 0 |
| `0x537f140` | 323 B | `S323` (`e/er skip_serializing_if`, copy 2) | 8 | 291 B | 0 |
| `0x276ee60` | 276 B | `S276` (`mptc/ptc`, copy 1) | 8 | 244 B | 0 |
| `0x5b065e0` | 276 B | `S276` (`mptc/ptc`, copy 2) | 8 | 244 B | 0 |

## Verification

```bash
python3 -B -O research/work-items/RE-009-i3923-abci-rmp-serde-wave9/verify.py --self-test --rebuild
python3 -B -O -m unittest -v tests/test_abci_i3923_rmp_serde_wave9_115.py
```
