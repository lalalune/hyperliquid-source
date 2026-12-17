# RE-012-i3921-save-l4-wrappers-and-ctor

## Summary

Independent clean-room Rust (`rustc 1.95.0`, `#![forbid(unsafe_code)]`, `--offline --locked`)
reconstruction of **6 previously unmatched first-party `info-api` `.text` FDEs (`1,266 B`)**
in Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

| Window ID | Target VA Range | File Offset | Size | Relocs | Raw-Equal | Non-Reloc Diffs | Role |
|---|---|---|---|---:|---:|---:|---|
| `node115-fp-i3921-save-l4-perp-273bb10` | `0x273bb10..0x273bd19` | `0x273ab10` | `521 B` | `18` | `454 B` | `0` | `info_server/src/save_l4_snapshots.rs:51` Perp L4 snapshot dispatcher |
| `node115-fp-i3921-save-l4-spot-273bd20` | `0x273bd20..0x273bf29` | `0x273ad20` | `521 B` | `18` | `453 B` | `0` | `info_server/src/save_l4_snapshots.rs:51` Spot L4 snapshot dispatcher |
| `node115-fp-i3921-save-l4-order-b0-2785d10` | `0x2785d10..0x2785d24` | `0x2784d10` | `20 B` | `1` | `16 B` | `0` | `info_server/src/save_l4_snapshots.rs` `0xb0` order-clone fn passed to detailed snapshot saver |
| `node115-fp-i3921-save-l4-order-a8-2774990` | `0x2774990..0x27749a4` | `0x2773990` | `20 B` | `1` | `16 B` | `0` | `info_server/src/save_l4_snapshots.rs` `0xa8` order-clone fn passed to detailed snapshot saver |
| `node115-fp-i3921-save-l4-l1map-drop-2776b70` | `0x2776b70..0x2776bde` | `0x2775b70` | `110 B` | `5` | `90 B` | `0` | Unwind `drop_in_place::<L1Map<Key, Val>>` (80-byte entries) invoked by `0x273bb10` & `0x273bd20` |
| `node115-fp-i3921-abci-bp-ctor-2978090` | `0x2978090..0x29780da` | `0x2977090` | `74 B` | `3` | `63 B` | `0` | `info_server/src/abci_state_info_handler.rs` `Box::pin` constructor wrapping matched inner poll `0x29780e0` |
| **Total** | **6 FDEs** | — | **`1,266 B`** | **`46` (`184 B`)** | **`1,092 B`** | **`0`** | **`1,082 / 1,082` non-relocation bytes equal (`100.00%`)** |

## Established Semantics

1. **`save_l4_perp` (`0x273bb10`) & `save_l4_spot` (`0x273bd20`)**:
   - Anchored by `.data.rel.ro` `core::panic::Location<'static>` structs `0x642cd18` (`info_server/src/save_l4_snapshots.rs:51:45`) and `0x642cd30` (`info_server/src/save_l4_snapshots.rs:51:80`).
   - Takes `(spec: Option<SnapshotSpec>, ex: &Exchange, path: &str, include_height: bool)`.
   - Optionally loads `ex.height` (`+0x28`), then dispatches:
     - `Some(spec)`: invokes detailed per-asset L4 snapshot saver (`0x22b6490`/`0x22b7510` for Perp, `0x22b7d50`/`0x22b6cd0` for Spot) passing either `0x2785d10` (`0xb0`) or `0x2774990` (`0xa8`) depending on `spec.include_extra`.
     - `None`: parallel-maps books slice (`+0x970` for Perp, `+0x14e0` for Spot) into `Vec<(Key, Val)>` (80-byte entries), converts into hybrid `L1Map` (`Small(VecDeque)` / `Large(BTreeMap)`), saves via `save_file` with or without height tuple, drops thin-pointer `SaveError`, and tears down `L1Map` (calling `0x2776b70` on unwind).
2. **`bp_2978090` (`0x2978090`)**:
   - Immediately precedes matched `abci_state_info_handler` inner async poll `0x29780e0` (`node115-fp-w8-info-api-29780e0`).
   - Allocates a 32-byte `Pin<Box<dyn Future<Output = u64> + Send + 'a>>` capturing `(&self.inner, ctx)` and pairs it with the `0x6442ba0` future vtable pointing at `0x29780e0`.

## Reproducibility & Controls

- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo 1.95.0 (f2d3ce0bd 2026-03-21)`, release profile (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`), `tikv-jemallocator = "=0.6.0"`.
- Zero byte transplantation; all Rust sources carry `#![forbid(unsafe_code)]`.
- Negative controls in `rebuild.py --self-test`:
  - Single-bit flip in non-relocation bytes rejected (`6/6`).
  - Relocation offset shift rejected (`46/46`).
  - Truncation by 1 byte rejected (`6/6`).
  - Bogus relocation kind rejected (`6/6`).
- Scope note: component `info-api` `identity` gate remains `false` (18 Location-anchored `info_server` FDEs and residual relocations remain for subsequent batches).

## Registry status (follow-up, 2026-12-17)

- Four windows from this packet were registered in commit 79a6501406: 0x2978090 (74 B), 0x2776b70 (110 B),
  0x2774990 (20 B) and 0x2785d10 (20 B), 224 B in total, with evidence pointing at this packet's records.json.
- The two dispatchers 0x273bb10 and 0x273bd20 are registered by RE-015-node115-info-api-identity-batch-1, not by this packet.
- The re-check (rebuild.py --verify --self-test, the registry lookup and the overlap scan) is appended to offline.log.
  No counts change.
