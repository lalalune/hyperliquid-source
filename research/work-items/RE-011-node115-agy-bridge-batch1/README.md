# RE-011 · Node #115 Bridge Batch 1 (`0x154ad50`, `0x3675e90`)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: `bridge` (first-party, clean-room Rust 1.95.0 rebuild; `hl-node` was read statically and never executed).

## Matched Complete `.eh_frame` FDEs (+1,862 B, 0 non-relocation diffs)

| Target VA | Extent | Size | Raw Equal | Fixed Equal | Relocs | LSDA | Semantics |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x154ad50` | `0x154ad50..0x154af9d` | 589 B | 525 / 589 | 525 / 525 | 16 | none | `LazyLock<parking_lot::Mutex<BTreeMap<Chain, BTreeMap<u128, [u8; 20]>>>>` address cache lookup (`cache_lookup/src/main.rs`, `#![forbid(unsafe_code)]`, repo-vendored `parking_lot 0.12.3`, 0 crates.io deps) |
| `0x3675e90` | `0x3675e90..0x3676389` | 1,273 B | 1,225 / 1,273 | 1,225 / 1,225 | 12 | equal | `ValidatorSet::to_update` descending-power converter (`vsu/dep.rs` + `vsu/vsu.rs`, 2-crate offline `rustc 1.95.0` rlib build) |

## Verification

```sh
python3 -B research/work-items/RE-011-node115-agy-bridge-batch1/verify.py --rebuild
python3 -B research/work-items/RE-011-node115-agy-bridge-batch1/verify.py --check
(cd research/work-items/RE-011-node115-agy-bridge-batch1 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_bridge_batch1_115 -v
```
