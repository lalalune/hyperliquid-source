# RE-001-node115-alt-serde-json-seq-tuples-w2

Clean-room offline Rust 1.95.0 reconstruction and relocation-qualified `.eh_frame` FDE verification of **`serde_json` (`1.0.154`, `raw_value` + `unbounded_depth`) `StrRead` `SeqAccess::next_element_seed`** 2-tuple deserializers and companion stdlib/vendored monomorphizations in Linux x86-64 node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, `tikv-jemallocator = "=0.6.0"`, `--target x86_64-unknown-linux-gnu`
- **Zero external registry dependencies:** `harness/Cargo.lock` has `0` `registry+` entries and builds offline under an empty `CARGO_HOME` using only repository-vendored crates (`src/node-runtime/vendor/`, `src/net-utils/vendor/`, `src/node115-consensus/vendor/`, `src/node115-risk-spot-keyed-refresh/vendor/`).
- **Verified windows:** `523` previously unregistered `#115` `.eh_frame` FDEs, `+69,309 B` (`+59,915 B` raw-equal, `0` non-relocation byte diffs, `0` extent mismatches):
  - `vendored-crates`: `120` FDEs, `63,740 B` (`56,107 B` raw-equal) — including `60` `serde_json::de::SeqAccess<StrRead>::next_element_seed` 2-tuple FDEs (`+54,596 B`) in `0x1dbe700..0x1df5000` covering `Address`/`User` (`H160`), `Hash` (`H256`), `Cloid` (`H128`) hex newtypes (`HexVisitor::Value = usize`), `L1Map<K, V>` (`Small(VecDeque)` / `Large(BTreeMap)` `Cap` niche `0x8000000000000001`/`2`), `NonZeroU32`/`NonZeroU64`, `Vec`-niched and out-of-line-`Drop` structs.
  - `rust-std`: `250` FDEs, `3,369 B` (`2,380 B` raw-equal)
  - `rust-core`: `111` FDEs, `1,321 B` (`876 B` raw-equal)
  - `rust-alloc`: `42` FDEs, `879 B` (`552 B` raw-equal)

## Verification

```bash
python3 research/work-items/RE-001-node115-alt-serde-json-seq-tuples-w2/verify.py --self-test
python3 -m unittest tests/test_alt_serde_json_seq_tuples_w2_115.py
```
