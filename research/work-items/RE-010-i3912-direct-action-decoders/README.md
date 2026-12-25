# RE-010 · #3912 · Rule-H-Strict Direct Action Payload Decoders (`ReadRefReader` + `StrRead`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-wire` (Issue #3912)
- **Toolchain:** `rustc 1.95.0` (LLVM 22.1.2), `--edition=2021 -Copt-level=3 -Coverflow-checks=on -Clto=thin -Ccodegen-units=16`, offline `--locked`, **0 `crates.io` registry entries**.

## Method & Result

`RE-010-alt-action-deserializers` instantiated direct (non-`Content`-buffered) `rmp_serde::Deserializer<ReadRefReader>` and `serde_json::Deserializer<StrRead>` readers only for `VoteGlobalAction`. This packet instantiates those same two direct readers across **all 92 `Action` payload types** of `src/node115-alt-trading-action-deserialize` (`harness/readers/src/lib.rs` + `harness/src/bin/direct_all.rs`), filters every candidate through exact non-relocation byte equality, operand literal/type-name/jump-table verification (`refers()`), and **strict Rule-H per-site callee verification (`other_callees()`)** covering both PLT32 and GOT calls.

| Metric | Count | Bytes |
| --- | ---: | ---: |
| Candidate unregistered operand-verified FDEs | 146 | 88,374 B |
| Withheld by strict Rule-H callee audit (`other_callees`) | 64 | 33,672 B |
| **Registered Rule-H-strict `#115` FDEs** | **82** | **54,702 B** |
| — First-party `action-wire` decoders (all literal/table verified) | 50 | 39,993 B |
| — Library generics (`dependency: vendored-crates`) | 32 | 14,709 B |
| Raw-equal bytes across registered windows | — | 51,111 B |

Notable newly matched first-party `action-wire` FDEs include `0x4684ce0` (8,460 B), `0x4689590` (8,143 B), `0x2b96f70` & `0x546ebf0` (`hip3_deploy`, 2 × 1,889 B), and `0x5973800` / `0x59b4c10` (2 × 799 B).

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-i3912-direct-action-decoders/rebuild.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_wire_i3912_direct_decoders_115 -v
(cd research/work-items/RE-010-i3912-direct-action-decoders && sha256sum -c MANIFEST.sha256)
```

**Ownership correction (#3906):** the windows compiled from `L1Map<K, V>`'s own serde code are now registered under
`foundation`, because `L1Map` is a `base` type. Counts above that call them action-wire predate this. The byte
comparisons did not change.

## Rebuild status (2026-12-25)

`harness/Cargo.lock` lacked `bytes` 1.11.1, which the source crate has used since `8d79c9230d`, so `--locked` refused to
build. The entry is added; it is the copy under `src/node115-l1-block-number-precompile/vendor`. No other version changed.

| Source of `node115-alt-trading-action-deserialize` | Recorded bodies rebuilt, all bytes equal |
| --- | ---: |
| commit `64667fec4e` (this packet), with the lockfile of that commit | 82 / 82 |
| main on 2026-12-25, with the corrected lockfile | 81 / 82 |

The one that is not rebuilt from current source is `0x485a190` (177 B). It was recorded as the drop of
`Result<Vec<(PerpCoin, MarginTableId)>, rmp_serde Error>`, a type the crate lost when `8d79c9230d` changed
`SetMarginTableIds` from a list of pairs to a map. In the node it is the drop of `Result<Vec<PerpAssetInfo>, rmp_serde
Error>`, whose rows have the same layout: its only caller is the reader of the `universe` rows of `PerpMeta`.
[RE-004-i3912-perp-asset-rows-drop](../RE-004-i3912-perp-asset-rows-drop/) compiles it from that type, and the window now
belongs to `assets` and uses that source. The record stays here; `rebuild.py --build` requires the other 81 to be rebuilt
equal. It compares the bodies and relocations of the recorded functions, whoever has registered them since. Symbol names are
not compared: several instances compile to one body, and which of them is recorded depends on symbol hashes.
