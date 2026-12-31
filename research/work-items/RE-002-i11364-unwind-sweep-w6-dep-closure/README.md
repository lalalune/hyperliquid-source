# RE-002 #11364 — Wave 6 Dependency Unwind Closure (`W6-dep`: `+181` compiled dependency unwinds)

- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, strictly read-only — never executed).
- **Base commit**: standalone on `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
- **Compiler**: `rustc 1.95.0 (59807616e 2026-04-14)`, 100% offline (`-j 2` max).
- **Claim status**: observation. Part of `#11364`. No gate change.
- **Partition**: strictly dependency-tagged functions (`rust-alloc`, `rust-core`, `rust-std`, `vendored-crates`); `0` first-party records (`0` overlap with `W5`/`W5b`/`W5c`/`W5d` first-party sweeps).

## Summary

This sweep freshly compiles and verifies **181 previously unregistered dependency `.eh_frame` / LSDA unwind records** across **14 `(component, dependency)` buckets** from **82 committed source packets**, achieving **`138` `equal` + `43` `padding` verdicts** (`0` differing; **`13,652` FDE bytes** and **`4,633` LSDA bytes** across **`122` LSDA tables**).

All records are auto-imported by `tools/unwind_registry.py` via `research/work-items/RE-002-i11364-unwind-sweep-w6-dep-closure/results.tsv`. Zero edits are made to `research/byte-windows.json`, any shard, `tools/`, `src/`, or `research/progress.json`.

- **Global unwind ledger count (`tools/unwind_registry.py`)**: `131,419` -> **`131,600`** (`+181` records).
- **Disjointness**: `0` overlap with all `131,419` committed ledger VAs on `bdf0209e0`, `0` overlap with all open unwind PRs (`#65099`, `#66583`, `#67430`, `#67438`, `#67726`, `#62988`, `#61679`), and `0` overlap with staged `W5`/`W5b`/`W5c`/`W5d` first-party sweeps (`0` first-party VAs included).

### Per-Bucket Dependency Unwind Delta (on `bdf0209e0`)

| Bucket (`component/dependency`) | Registered Dep FDEs | Before W6-dep (`bdf0209e0`) | Added by W6-dep | After W6-dep | Remaining Open |
| --- | ---: | ---: | ---: | ---: | ---: |
| `foundation/rust-alloc` | `10,363` | `9,936` | `+95` (`62` equal, `33` padding) | `10,031/10,363` | `332` |
| `foundation/rust-core` | `19,683` | `19,368` | `+36` (`32` equal, `4` padding) | `19,404/19,683` | `279` |
| `orderbook/rust-alloc` | `70` | `54` | `+8` (`8` equal, `0` padding) | `62/70` | `8` |
| `foundation/vendored-crates` | `57,215` | `56,464` | `+8` (`8` equal, `0` padding) | `56,472/57,215` | `743` |
| `exchange/rust-alloc` | `83` | `46` | `+7` (`7` equal, `0` padding) | `53/83` | `30` |
| `node-runtime/rust-core` | `267` | `249` | `+7` (`5` equal, `2` padding) | `256/267` | `11` |
| `exchange/rust-core` | `84` | `44` | `+5` (`5` equal, `0` padding) | `49/84` | `35` |
| `orderbook/rust-std` | `4` | `0` | `+4` (`4` equal, `0` padding) | `4/4` | `0` |
| `abci/rust-core` | `187` | `146` | `+3` (`3` equal, `0` padding) | `149/187` | `38` |
| `orderbook/rust-core` | `47` | `34` | `+3` (`1` equal, `2` padding) | `37/47` | `10` |
| `abci/rust-alloc` | `84` | `54` | `+2` (`1` equal, `1` padding) | `56/84` | `28` |
| `orderbook/vendored-crates` | `43` | `37` | `+1` (`0` equal, `1` padding) | `38/43` | `5` |
| `abci/rust-std` | `23` | `8` | `+1` (`1` equal, `0` padding) | `9/23` | `14` |
| `foundation/rust-std` | `1,163` | `1,146` | `+1` (`1` equal, `0` padding) | `1,147/1,163` | `16` |
| **Touched Buckets Subtotal** | **`89,316`** | **`87,586`** | **`+181` (`138` equal, `43` padding)** | **`87,767/89,316`** | **`1,549`** |

## Method and Limits

- Every record is extracted from a fresh offline `rustc 1.95.0 (59807616e 2026-04-14)` object file compiled from committed MIT source packets, matched against node `#115` via `tools/unwind_compare_115.py` requiring exact extent, `>= 8` non-relocation code bytes, 100% non-relocation code equality (`same_code`), psABI relocation relaxation check (`relaxed`), and `cause in ("equal", "padding")`. Zero bytes are copied from node `#115`.
- `padding` verdicts (`43` records) agree on `range`, `cie`, `personality`, `lsda`, `types`, and trimmed CFA instructions, differing only by trailing `DW_CFA_nop` padding bytes from single-object vs whole-binary `.eh_frame` layout.
- No claim is made about relocated callees, original monomorphized source names, or whole-ELF identity. No acceptance gate changes.

## Verification

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-w6-dep-closure
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --check
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest -v tests/test_unwind_sweep_w6_dep_closure_115.py
```

## Verified Dependency Unwind Records (`181` total: `138` `equal`, `43` `padding`)

| Start VA | Component | Dependency | Result | Record Digest | FDE B | LSDA B | Source Packet |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `0x1584de0` | `foundation` | `rust-core` | `equal` | `9f6dcc3ecde0018b` | `68` | `0` | `RE-002-node115-core-debug-partials` |
| `0x18835a0` | `foundation` | `rust-alloc` | `equal` | `d069f953f7bbfb15` | `128` | `29` | `RE-001-i3906-rmp-vector-unwind` |
| `0x188a7a0` | `foundation` | `rust-alloc` | `equal` | `8602a330a0b4f859` | `128` | `29` | `RE-001-i3906-rmp-vector-unwind` |
| `0x189ab00` | `foundation` | `rust-alloc` | `padding` | `e3aeebf9dce74aec` | `88` | `20` | `RE-001-i3906-rmp-deque-tree` |
| `0x189bbd0` | `foundation` | `rust-alloc` | `padding` | `e3aeebf9dce74aec` | `88` | `20` | `RE-001-i3906-rmp-deque-tree` |
| `0x1c5cef0` | `foundation` | `rust-core` | `equal` | `15cb1a1d87f162dc` | `52` | `57` | `RE-001-foundation-bulk-cleanups` |
| `0x1ca1b90` | `abci` | `rust-alloc` | `equal` | `7fa9c61d245b4b0e` | `84` | `81` | `RE-009-node115-abci-outcome-collector` |
| `0x1cf6810` | `orderbook` | `rust-alloc` | `equal` | `f9401be6c6cbae00` | `84` | `73` | `RE-006-level-bulk-1cf6810` |
| `0x1d13820` | `foundation` | `rust-alloc` | `equal` | `4336c844332751e9` | `84` | `153` | `RE-001-i3914-vote-loader-115` |
| `0x1d30990` | `foundation` | `rust-alloc` | `equal` | `0329fd80e0c163ef` | `84` | `54` | `RE-001-node115-base-l1map-from-iter` |
| `0x1d33ec0` | `orderbook` | `rust-alloc` | `equal` | `f9401be6c6cbae00` | `84` | `73` | `RE-006-level-bulk-1cf6810` |
| `0x1d34940` | `foundation` | `rust-alloc` | `equal` | `384b363bba62f935` | `84` | `81` | `RE-001-foundation-bulk-cleanups` |
| `0x1d3ff90` | `foundation` | `rust-alloc` | `padding` | `f7582ac03c50046f` | `84` | `105` | `RE-001-node115-owned-tree-bulk-push` |
| `0x23007c0` | `exchange` | `rust-core` | `equal` | `8efe5995058e492f` | `52` | `0` | `RE-002-node115-row-deque-drop` |
| `0x2308440` | `abci` | `rust-core` | `equal` | `eba56144f3aa3d0c` | `104` | `14` | `RE-009-node115-abci-outcome-collector` |
| `0x230eae0` | `foundation` | `rust-core` | `equal` | `c69d46a7cb037377` | `64` | `57` | `RE-001-foundation-bulk-cleanups` |
| `0x230ec40` | `foundation` | `rust-core` | `equal` | `9ae63370b9a90727` | `108` | `73` | `RE-002-i3929-rust-core-drop-layouts` |
| `0x2310290` | `foundation` | `rust-alloc` | `padding` | `0c7b11ef15a367a2` | `72` | `29` | `RE-001-i3906-paired-map-cleanup` |
| `0x2324580` | `foundation` | `rust-alloc` | `equal` | `b9281af94cfc6ba9` | `84` | `49` | `RE-002-node115-deque-pair-vec-drop` |
| `0x2347e70` | `orderbook` | `rust-alloc` | `equal` | `ec9b4854cf8de1a3` | `84` | `41` | `RE-006-level-collect-2351290` |
| `0x2351290` | `orderbook` | `rust-alloc` | `equal` | `ec9b4854cf8de1a3` | `84` | `41` | `RE-006-level-collect-2351290` |
| `0x2355610` | `foundation` | `vendored-crates` | `equal` | `0d864bf8dbfd0d0e` | `84` | `21` | `RE-002-i3929-zforks-byte-matches-wave5` |
| `0x236eaa0` | `abci` | `rust-alloc` | `padding` | `7d400971b836fec6` | `84` | `125` | `RE-009-node115-abci-outcome-collector` |
| `0x236f6f0` | `foundation` | `rust-alloc` | `equal` | `d5c9bd7dbe1ec3b4` | `72` | `61` | `RE-001-foundation-deque-promote-96` |
| `0x2373760` | `foundation` | `rust-alloc` | `equal` | `a53f447720d697f6` | `84` | `22` | `RE-001-foundation-reserve-keys` |
| `0x23776c0` | `foundation` | `rust-alloc` | `padding` | `3fe0efb9f074939e` | `84` | `14` | `RE-001-foundation-tagged-tree` |
| `0x237dab0` | `foundation` | `rust-alloc` | `equal` | `ced80d2a58b99949` | `80` | `14` | `RE-001-i3906-ring-alignment` |
| `0x239dc10` | `foundation` | `rust-core` | `equal` | `1c7cd9beeafe7f1f` | `64` | `21` | `RE-001-i3906-partial168` |
| `0x2429f30` | `foundation` | `rust-core` | `equal` | `7b1db9c91d809047` | `52` | `0` | `RE-002-i3929-rust-core-drop-layouts` |
| `0x2483810` | `exchange` | `rust-alloc` | `equal` | `0138216cc45b504d` | `76` | `0` | `RE-010-i3919-perp-row-iter` |
| `0x24abed0` | `foundation` | `rust-core` | `padding` | `0925d09092b1ff69` | `84` | `25` | `RE-001-i3906-slice40` |
| `0x24b2fa0` | `foundation` | `rust-core` | `equal` | `d71507ff54b8f38a` | `76` | `37` | `RE-001-foundation-deque-promote-96` |
| `0x24b4d50` | `foundation` | `rust-core` | `equal` | `c69d46a7cb037377` | `64` | `57` | `RE-001-foundation-bulk-cleanups` |
| `0x24e9ec0` | `orderbook` | `rust-std` | `equal` | `407699b7eebebd09` | `72` | `0` | `RE-010-i3912-vecdeque-debug` |
| `0x24e9fc0` | `orderbook` | `rust-std` | `equal` | `4ad780642730e66e` | `72` | `0` | `RE-010-i3912-vecdeque-debug` |
| `0x24fd660` | `exchange` | `rust-alloc` | `equal` | `72b670d428683343` | `96` | `0` | `RE-010-i3919-perp-row-iter` |
| `0x2501790` | `foundation` | `rust-alloc` | `equal` | `7a837c1ec30d2476` | `96` | `0` | `RE-002-node115-row-deque-drop` |
| `0x2516380` | `foundation` | `rust-alloc` | `equal` | `edf67e9d6c43d0d7` | `76` | `0` | `RE-001-i3906-deque-fold-width` |
| `0x251a960` | `foundation` | `rust-alloc` | `equal` | `abaaa7251ae37947` | `80` | `0` | `RE-001-i3906-deque-fold-width` |
| `0x2673a20` | `foundation` | `rust-alloc` | `padding` | `085058c9965792ca` | `84` | `37` | `RE-002-node115-deque-pair-vec-drop` |
| `0x26b08f0` | `foundation` | `rust-core` | `equal` | `15cb1a1d87f162dc` | `52` | `57` | `RE-001-foundation-bulk-cleanups` |
| `0x2776f90` | `foundation` | `rust-alloc` | `equal` | `c1f9a730a94041d9` | `60` | `0` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x2781e60` | `foundation` | `rust-core` | `equal` | `c69d46a7cb037377` | `64` | `57` | `RE-001-foundation-bulk-cleanups` |
| `0x282a400` | `foundation` | `rust-core` | `equal` | `44ceb79808a831c7` | `80` | `0` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x29eb2c0` | `foundation` | `rust-core` | `equal` | `288ed208aa675792` | `20` | `0` | `RE-001-i3906-wide-tree-guard` |
| `0x2b7ee50` | `foundation` | `rust-core` | `equal` | `10018e269a33ab86` | `104` | `49` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x2c8e4d0` | `exchange` | `rust-alloc` | `equal` | `fc3bc493cbbbcaad` | `72` | `12` | `RE-010-i3919-perp-row-iter` |
| `0x2c9dac0` | `exchange` | `rust-core` | `equal` | `481077c70c562b19` | `60` | `18` | `RE-001-foundation-tagged-tree` |
| `0x2db0a10` | `foundation` | `rust-alloc` | `padding` | `fcfa8dfd11df0846` | `36` | `12` | `RE-001-i3906-smallmap-reset` |
| `0x2ddd410` | `orderbook` | `rust-core` | `equal` | `614ea6d73b9b8173` | `76` | `15` | `RE-006-level-option-2ddd410` |
| `0x2ded080` | `foundation` | `rust-core` | `equal` | `1541e9488baf8cdc` | `72` | `26` | `RE-001-i3906-row304` |
| `0x2df37a0` | `foundation` | `rust-core` | `equal` | `1541e9488baf8cdc` | `72` | `26` | `RE-001-i3906-row304` |
| `0x30013c0` | `foundation` | `rust-alloc` | `padding` | `e62b92a639bbba35` | `84` | `33` | `RE-001-i3906-rmp-callback-unwind` |
| `0x3001f10` | `foundation` | `rust-alloc` | `equal` | `97c0d643df8aa1d0` | `72` | `12` | `RE-001-i3906-rmp-box-size` |
| `0x3003080` | `foundation` | `rust-alloc` | `padding` | `95fe24023cd69dd8` | `20` | `0` | `RE-001-i3906-rmp-wide-tags` |
| `0x3006f50` | `foundation` | `rust-alloc` | `equal` | `33c75050b9806ae6` | `56` | `0` | `RE-001-i3906-rmp-iterator-widths` |
| `0x3007600` | `foundation` | `rust-alloc` | `equal` | `d15072b9a6ef3f20` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x3009f00` | `foundation` | `rust-alloc` | `equal` | `d15072b9a6ef3f20` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x300ab00` | `foundation` | `rust-alloc` | `equal` | `d15072b9a6ef3f20` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x300b5c0` | `foundation` | `rust-alloc` | `equal` | `35cf8ab750b7e17e` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x300c620` | `foundation` | `rust-alloc` | `equal` | `29854672b948edf3` | `44` | `0` | `RE-001-i3906-rmp-order-drops` |
| `0x300c6b0` | `foundation` | `rust-alloc` | `equal` | `12bbc88a007bbabe` | `44` | `0` | `RE-001-i3906-rmp-order-drops` |
| `0x300cb30` | `foundation` | `rust-alloc` | `padding` | `afe86671f2c4ba27` | `20` | `0` | `RE-001-i3906-rmp-map-widths` |
| `0x300d070` | `foundation` | `rust-alloc` | `padding` | `9e80c5c75b65442f` | `20` | `0` | `RE-001-i3906-rmp-wide-tags` |
| `0x300d970` | `foundation` | `rust-alloc` | `padding` | `7dfde95e01b3d174` | `20` | `0` | `RE-001-i3906-rmp-adjusted-tail` |
| `0x300da10` | `foundation` | `rust-alloc` | `equal` | `12bbc88a007bbabe` | `44` | `0` | `RE-001-i3906-rmp-order-drops` |
| `0x300e400` | `foundation` | `rust-alloc` | `equal` | `d15072b9a6ef3f20` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x30105d0` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x3011310` | `foundation` | `rust-alloc` | `equal` | `12bbc88a007bbabe` | `44` | `0` | `RE-001-i3906-rmp-order-drops` |
| `0x3011f60` | `foundation` | `rust-alloc` | `equal` | `8602a330a0b4f859` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x30135b0` | `foundation` | `rust-alloc` | `padding` | `937f5579d4c2100c` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x3013600` | `foundation` | `rust-alloc` | `padding` | `937f5579d4c2100c` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x3014130` | `foundation` | `rust-alloc` | `equal` | `d15072b9a6ef3f20` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x3014530` | `foundation` | `rust-alloc` | `equal` | `33c75050b9806ae6` | `56` | `0` | `RE-001-i3906-rmp-iterator-widths` |
| `0x3016640` | `foundation` | `rust-alloc` | `padding` | `cc1c50d7a054eee2` | `64` | `0` | `RE-001-i3906-rmp-indexed-pair` |
| `0x3017d50` | `foundation` | `rust-alloc` | `equal` | `1bda8df8b4b3e168` | `84` | `33` | `RE-001-i3906-rmp-back-field` |
| `0x301b6c0` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x301b780` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x301b950` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x301ba10` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x301d020` | `foundation` | `rust-alloc` | `padding` | `afe86671f2c4ba27` | `20` | `0` | `RE-001-i3906-rmp-map-widths` |
| `0x301dbf0` | `foundation` | `rust-alloc` | `equal` | `8602a330a0b4f859` | `128` | `29` | `RE-001-i3906-rmp-row-projections` |
| `0x30214d0` | `foundation` | `rust-alloc` | `padding` | `937f5579d4c2100c` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x3021a40` | `foundation` | `rust-alloc` | `equal` | `97b718fdc4b92e00` | `84` | `33` | `RE-001-i3906-rmp-tag134` |
| `0x3022d00` | `foundation` | `rust-alloc` | `padding` | `937f5579d4c2100c` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x3023460` | `foundation` | `rust-alloc` | `equal` | `10de7f8533002cfe` | `84` | `17` | `RE-001-i3906-rmp-ring-guard` |
| `0x3033ff0` | `foundation` | `rust-alloc` | `padding` | `4cdb053f889ea1fe` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x3034040` | `foundation` | `rust-alloc` | `padding` | `4cdb053f889ea1fe` | `20` | `0` | `RE-001-i3906-rmp-error-location` |
| `0x35bf930` | `foundation` | `rust-alloc` | `equal` | `4359325e0d542818` | `48` | `0` | `RE-001-i3906-tree-value32` |
| `0x3652650` | `foundation` | `rust-alloc` | `padding` | `085058c9965792ca` | `84` | `37` | `RE-002-node115-deque-pair-vec-drop` |
| `0x38777b0` | `foundation` | `rust-alloc` | `equal` | `1fbb5bc289e352ae` | `60` | `0` | `RE-001-tree-prune-38777b0` |
| `0x3889fa0` | `foundation` | `rust-alloc` | `equal` | `15120b97a9d0f28c` | `68` | `26` | `RE-001-owned-promote-3889fa0` |
| `0x388b2b0` | `foundation` | `rust-alloc` | `equal` | `6467b07a87e8e406` | `68` | `26` | `RE-001-event-promote-388ce10` |
| `0x388bae0` | `foundation` | `rust-alloc` | `equal` | `5ade26f38ff853b2` | `68` | `26` | `RE-001-ring-promote-388bae0` |
| `0x3892680` | `foundation` | `rust-alloc` | `equal` | `336a58ec82d031f0` | `68` | `53` | `RE-001-subdeployer-3892680` |
| `0x38f8cd0` | `foundation` | `rust-core` | `padding` | `6b479dd2867642a5` | `104` | `20` | `RE-009-i3910-paths41` |
| `0x38fa3f0` | `foundation` | `rust-core` | `equal` | `8dd42750cf99503b` | `300` | `37` | `RE-001-vote-cleanup-38fa3f0` |
| `0x38faba0` | `foundation` | `rust-core` | `equal` | `e6e5ee8c2d71185c` | `64` | `0` | `RE-001-core-adapters-38ed080` |
| `0x38fb430` | `foundation` | `rust-core` | `equal` | `d9298a8c987045a7` | `76` | `49` | `RE-002-node115-action-tracker-drop` |
| `0x3902f30` | `foundation` | `rust-alloc` | `equal` | `ef08a821c3b3529d` | `64` | `0` | `RE-001-tagged-remove-3902f30` |
| `0x393bb00` | `foundation` | `rust-core` | `equal` | `75af0ad029afe092` | `76` | `0` | `RE-001-vector-drains-393bb00` |
| `0x393bd90` | `foundation` | `rust-core` | `equal` | `75af0ad029afe092` | `76` | `0` | `RE-001-vector-drains-393bb00` |
| `0x393f740` | `foundation` | `rust-core` | `equal` | `7a565e0176fa4cff` | `80` | `41` | `RE-001-vector-drains-393bb00` |
| `0x3d57260` | `foundation` | `rust-core` | `equal` | `a28ef32fed24d527` | `76` | `33` | `RE-001-i3906-store-prefix` |
| `0x3d5ccf0` | `foundation` | `rust-alloc` | `equal` | `4d2e158eb922e145` | `84` | `14` | `RE-009-i3910-storage-dec24-annotation-in-place-collect` |
| `0x3d8c110` | `foundation` | `rust-core` | `equal` | `a28ef32fed24d527` | `76` | `33` | `RE-001-i3906-store-prefix` |
| `0x3d9b280` | `foundation` | `rust-alloc` | `equal` | `7fd593c8835806fc` | `20` | `0` | `RE-001-i3906-keep-last-rows` |
| `0x3da5080` | `foundation` | `rust-alloc` | `equal` | `b9281af94cfc6ba9` | `84` | `49` | `RE-002-node115-deque-pair-vec-drop` |
| `0x3da6000` | `foundation` | `rust-alloc` | `padding` | `81a69e3acefa93c8` | `84` | `25` | `RE-001-i3906-outer-row40` |
| `0x3dbd970` | `foundation` | `rust-alloc` | `equal` | `49527101f37a5dd4` | `76` | `20` | `RE-001-i3906-btree-key-collector` |
| `0x3dcf5a0` | `foundation` | `rust-alloc` | `padding` | `3de32828fff599ed` | `84` | `61` | `RE-008-node115-lifecycle-vec-from-btree-iter` |
| `0x3f1ddb0` | `foundation` | `rust-alloc` | `equal` | `aff5d811abf929df` | `60` | `16` | `RE-001-i3906-reader-error-slots` |
| `0x3f283a0` | `foundation` | `rust-alloc` | `equal` | `88aa096df1e62af5` | `60` | `16` | `RE-001-i3906-reader-niche-drop` |
| `0x3f2f1c0` | `foundation` | `rust-alloc` | `padding` | `a0e82d5501eb8272` | `60` | `37` | `RE-001-i3906-reader-success-layout` |
| `0x3f35760` | `foundation` | `rust-alloc` | `padding` | `d394958e3eee2d59` | `60` | `37` | `RE-001-i3906-vote-reader-tags` |
| `0x4356650` | `foundation` | `rust-alloc` | `equal` | `f868bdc0f45f3b44` | `60` | `12` | `RE-001-i3906-erased-rows` |
| `0x452d790` | `foundation` | `rust-core` | `padding` | `0925d09092b1ff69` | `84` | `25` | `RE-001-i3906-slice40` |
| `0x458f660` | `exchange` | `rust-alloc` | `equal` | `968d70a34a251e9a` | `96` | `0` | `RE-010-i3919-perp-row-iter` |
| `0x47f03b0` | `foundation` | `vendored-crates` | `equal` | `d4e43b434e436826` | `80` | `0` | `RE-002-node115-pair-readers-value-unit` |
| `0x47f2be0` | `foundation` | `vendored-crates` | `equal` | `c7e8046840552dd9` | `72` | `0` | `RE-002-node115-pair-readers-value-unit` |
| `0x47f7940` | `foundation` | `vendored-crates` | `equal` | `f856f9b7e1d76abe` | `64` | `0` | `RE-002-node115-pair-readers-value-unit` |
| `0x47fc260` | `foundation` | `vendored-crates` | `equal` | `bdc076379056decd` | `64` | `0` | `RE-002-node115-pair-readers-value-unit` |
| `0x47fe1e0` | `foundation` | `vendored-crates` | `equal` | `33864e4c63cfb3a3` | `64` | `0` | `RE-002-node115-pair-readers-value-unit` |
| `0x4857ff0` | `foundation` | `rust-alloc` | `equal` | `d069f953f7bbfb15` | `128` | `29` | `RE-001-i3906-rmp-vector-unwind` |
| `0x485f070` | `foundation` | `rust-alloc` | `equal` | `8602a330a0b4f859` | `128` | `29` | `RE-001-i3906-rmp-vector-unwind` |
| `0x486eed0` | `foundation` | `rust-alloc` | `padding` | `e3aeebf9dce74aec` | `88` | `20` | `RE-001-i3906-rmp-deque-tree` |
| `0x486fe20` | `foundation` | `rust-alloc` | `padding` | `e3aeebf9dce74aec` | `88` | `20` | `RE-001-i3906-rmp-deque-tree` |
| `0x4ccc300` | `orderbook` | `rust-alloc` | `equal` | `f9401be6c6cbae00` | `84` | `73` | `RE-006-level-bulk-1cf6810` |
| `0x4ccdb60` | `foundation` | `rust-alloc` | `padding` | `f7582ac03c50046f` | `84` | `105` | `RE-001-node115-owned-tree-bulk-push` |
| `0x4cece00` | `foundation` | `rust-alloc` | `equal` | `0329fd80e0c163ef` | `84` | `54` | `RE-001-node115-base-l1map-from-iter` |
| `0x4cf8060` | `orderbook` | `rust-alloc` | `equal` | `f9401be6c6cbae00` | `84` | `73` | `RE-006-level-bulk-1cf6810` |
| `0x4d08d80` | `foundation` | `rust-alloc` | `equal` | `4336c844332751e9` | `84` | `153` | `RE-001-i3914-vote-loader-115` |
| `0x4d5d130` | `foundation` | `rust-alloc` | `padding` | `085058c9965792ca` | `84` | `37` | `RE-002-node115-deque-pair-vec-drop` |
| `0x4dc08e0` | `foundation` | `rust-alloc` | `padding` | `fcfa8dfd11df0846` | `36` | `12` | `RE-001-i3906-smallmap-reset` |
| `0x4e37a10` | `orderbook` | `vendored-crates` | `padding` | `aa344c70ea1378cf` | `60` | `0` | `RE-006-slot-map-4e37a10` |
| `0x51b5450` | `node-runtime` | `rust-core` | `equal` | `92d398d4a3c172a7` | `76` | `41` | `RE-008-node115-alt-deque-map-drop-51b5450` |
| `0x51b5fd0` | `node-runtime` | `rust-core` | `equal` | `92d398d4a3c172a7` | `76` | `41` | `RE-008-node115-alt-deque-map-drop-51b5450` |
| `0x51c4ab0` | `foundation` | `rust-core` | `equal` | `e6e5ee8c2d71185c` | `64` | `0` | `RE-001-core-adapters-38ed080` |
| `0x51c55c0` | `foundation` | `rust-core` | `equal` | `9ae63370b9a90727` | `108` | `73` | `RE-002-i3929-rust-core-drop-layouts` |
| `0x51d7d80` | `orderbook` | `rust-alloc` | `equal` | `7457248e73b77005` | `68` | `20` | `RE-006-tree-row-51d9190` |
| `0x51d9190` | `orderbook` | `rust-alloc` | `equal` | `7457248e73b77005` | `68` | `20` | `RE-006-tree-row-51d9190` |
| `0x5251620` | `exchange` | `rust-alloc` | `equal` | `75af0ad029afe092` | `76` | `0` | `RE-001-vector-drains-393bb00` |
| `0x5253240` | `foundation` | `rust-core` | `equal` | `75af0ad029afe092` | `76` | `0` | `RE-001-vector-drains-393bb00` |
| `0x543d120` | `node-runtime` | `rust-core` | `equal` | `4b8c18eecd8bcfe5` | `76` | `0` | `RE-012-i3927-signer-fold-placement` |
| `0x5629d60` | `exchange` | `rust-alloc` | `equal` | `fc3bc493cbbbcaad` | `72` | `12` | `RE-010-i3919-perp-row-iter` |
| `0x5639410` | `exchange` | `rust-core` | `equal` | `481077c70c562b19` | `60` | `18` | `RE-001-foundation-tagged-tree` |
| `0x563a360` | `foundation` | `rust-core` | `equal` | `5af28ada6e89d421` | `64` | `57` | `RE-002-node115-context-container-drop` |
| `0x565bfc0` | `abci` | `rust-std` | `equal` | `8da407eba0f5e79c` | `72` | `37` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x565c0c0` | `foundation` | `rust-std` | `equal` | `1472066d6b97f30e` | `84` | `41` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x57d9370` | `foundation` | `rust-core` | `padding` | `0925d09092b1ff69` | `84` | `25` | `RE-001-i3906-slice40` |
| `0x57f35c0` | `foundation` | `rust-alloc` | `padding` | `e88504ac4fba3e63` | `20` | `0` | `RE-001-i3906-partition-registration` |
| `0x582bcf0` | `orderbook` | `rust-std` | `equal` | `407699b7eebebd09` | `72` | `0` | `RE-010-i3912-vecdeque-debug` |
| `0x582bdf0` | `orderbook` | `rust-std` | `equal` | `4ad780642730e66e` | `72` | `0` | `RE-010-i3912-vecdeque-debug` |
| `0x5858630` | `exchange` | `rust-alloc` | `equal` | `968d70a34a251e9a` | `96` | `0` | `RE-010-i3919-perp-row-iter` |
| `0x59538b0` | `node-runtime` | `rust-core` | `equal` | `4d5cb75db5cb7428` | `28` | `0` | `RE-012-i3927-iterator-row-unwind` |
| `0x59562f0` | `foundation` | `rust-alloc` | `padding` | `0c7b11ef15a367a2` | `72` | `29` | `RE-001-i3906-paired-map-cleanup` |
| `0x59d0c90` | `foundation` | `rust-alloc` | `equal` | `213d24c6d605ebdb` | `84` | `29` | `RE-002-i11390-sysroot-dec25-w1` |
| `0x59d39b0` | `node-runtime` | `rust-core` | `padding` | `9c2df5e510b78dcc` | `84` | `29` | `RE-012-i3927-iterator-row-unwind` |
| `0x5a3c400` | `node-runtime` | `rust-core` | `padding` | `81e1ff30f7833be3` | `64` | `53` | `RE-008-node115-coroutine-drop-5a3c400` |
| `0x5a3e1d0` | `orderbook` | `rust-core` | `padding` | `fcf5c7850b5b9234` | `136` | `49` | `RE-007-node115-dex-event-record-drop` |
| `0x5a45720` | `node-runtime` | `rust-core` | `equal` | `e247980dc084facc` | `64` | `0` | `RE-008-node115-arc-list-map-drop-5a45720` |
| `0x5a8c9f0` | `foundation` | `rust-alloc` | `equal` | `1722fb3672b55cd6` | `60` | `12` | `RE-001-i3906-arc-release-pair` |
| `0x5b0cb20` | `orderbook` | `rust-core` | `padding` | `0cbab797d8d9bfcc` | `184` | `37` | `RE-001-foundation-tagged-tree` |
| `0x5b0df60` | `abci` | `rust-core` | `equal` | `adbf1c2c18baf5b5` | `72` | `33` | `RE-001-node115-p08-small-drops` |
| `0x5b14990` | `foundation` | `rust-core` | `equal` | `012d4b99c282d96b` | `84` | `29` | `RE-001-i3906-cache-iterator24` |
| `0x5b1b650` | `abci` | `rust-core` | `equal` | `eba56144f3aa3d0c` | `104` | `14` | `RE-009-node115-abci-outcome-collector` |
| `0x5b1f550` | `exchange` | `rust-core` | `equal` | `84f35ce37e77afa6` | `76` | `0` | `RE-001-node115-p08-small-drops` |
| `0x5b20e00` | `exchange` | `rust-core` | `equal` | `481077c70c562b19` | `60` | `18` | `RE-001-foundation-tagged-tree` |
| `0x5b22bf0` | `foundation` | `rust-core` | `equal` | `9ae63370b9a90727` | `108` | `73` | `RE-002-i3929-rust-core-drop-layouts` |
| `0x5b2c860` | `foundation` | `rust-alloc` | `equal` | `23a06bfaca185302` | `20` | `0` | `RE-001-i3906-keep-last-rows` |
| `0x5b2cb80` | `foundation` | `rust-alloc` | `equal` | `808e8213d7cb0c42` | `20` | `0` | `RE-001-i3906-keep-last-rows` |
| `0x5b2d070` | `foundation` | `rust-alloc` | `equal` | `84180f5e846111a2` | `76` | `0` | `RE-001-i3926-str-u64-dedup-by` |
| `0x5b4f8c0` | `foundation` | `rust-alloc` | `equal` | `b9281af94cfc6ba9` | `84` | `49` | `RE-002-node115-deque-pair-vec-drop` |
| `0x5b4fa60` | `foundation` | `rust-alloc` | `padding` | `0925d09092b1ff69` | `84` | `25` | `RE-001-i3906-nested-row32` |
| `0x5b99c80` | `foundation` | `rust-alloc` | `equal` | `49e1d17c4cd82585` | `80` | `45` | `RE-001-i3906-cache-iterator24` |
| `0x5bc3e50` | `foundation` | `rust-alloc` | `equal` | `b1cfac2e0e319bfd` | `88` | `61` | `RE-002-i3929-zforks-byte-matches-wave6` |
| `0x5bcf010` | `foundation` | `rust-core` | `equal` | `e6624c4858b84d33` | `60` | `25` | `RE-001-node115-p08-small-drops` |
| `0x5bd45f0` | `foundation` | `rust-core` | `equal` | `f868bdc0f45f3b44` | `60` | `12` | `RE-001-i3906-erased-rows` |
| `0x5bd4dc0` | `foundation` | `rust-core` | `equal` | `e6624c4858b84d33` | `60` | `25` | `RE-001-node115-p08-small-drops` |
| `0x5bd51a0` | `foundation` | `vendored-crates` | `equal` | `95a313a966a0f8bd` | `84` | `32` | `RE-002-i3929-zforks-byte-matches-wave6` |
| `0x5bda990` | `foundation` | `vendored-crates` | `equal` | `399b73abfe7c9b46` | `64` | `41` | `RE-002-i3929-zforks-byte-matches-wave5` |
