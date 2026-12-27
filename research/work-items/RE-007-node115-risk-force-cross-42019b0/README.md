# RE-007: node #115 position force-cross leverage (`0x42019b0`)

Static comparison showing that the complete node #115 risk position force-cross leverage helper, including default-row insertion, isolated margin return with saturating overflow reporting, lazy initialization hook, and both notification boundaries, can be reproduced from safe Rust. The target is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `583c398321`. All addresses are linked virtual addresses and intervals are half open.

## Result

| Measurement | Observation |
| --- | --- |
| Target and STT_FUNC | `0x42019b0..0x4201dc4`, file offset `0x42009b0`, 1,044 / 1,044 bytes |
| Raw agreement | 970 / 1,044 bytes |
| Non-relocation agreement | 964 / 964 bytes (100.00%), zero differences |
| RELA | 6 PLT32, 10 PC32, 4 GOTPCREL, all 20 operands bound |
| Unwind | FDE `0xe88dd4` (80 bytes, length `0x4c`), header index 75606, CIE `0xca6ed8`, identical CFA including padding, peak rsp+352, NO-LSDA |
| Direct caller | `0x447e41a` in `0x447df40..0x447e7b7` |
| Target body SHA-256 | `1ec107d9af9b29b937893a565a19eef17e4883ee516e1860a1ab31cc4df6a74f` |
| Object body SHA-256 | `6277f3b3965a68cb0384a575abe52b7f3349215f82b7665f12d30f041b9d2711` |

## Observations

- The first four direct calls go to entry lookup `0x3cd25c0`, default leverage `0x420adb0`, B-tree vacant insertion `0x3708e80` and deque insertion `0x4546900`. An existing record contributes its size at `+0x10` and `NonZeroU32` divisor at `+4`. A newly inserted record contributes zero size and `None` as the previous divisor. Insertion checks `asset / 10_000 == metadata + 0x50` and `asset % 10_000 < metadata.len`, taking the u32 table from the 32-byte metadata element at `+0x18` into record `+0x38`.
- At `0x4201c0d` the seventh argument supplies a reference to a target leverage `&u32`. If the record already has table `50` and `Leverage::Cross(new_lev)`, the update is skipped. Otherwise, when the record is `Leverage::Isolated { leverage, raw_usd }`, it skips if `leverage > new_lev`, and else adds `raw_usd` into the sixth argument (`cash: &mut i64`), saturating via `quantity_alert` (`0x4524e40`, `l1/src/qtys/mod.rs:834:1`) on signed overflow.
- Before writing table `50` and `Leverage::Cross(new_lev)`, the function checks the `std::sync::Once` state at `0x64f01d8` (`LazyLock` base `0x64f01c0`, initializer `0x1568de0`) and invokes `std::sync::Once::call` (`0x5c87d50` via GOT `0x64df9f0`) with vtable `0x63fe250` and location `std/src/sync/once.rs:219:20` when uninitialized.
- The call at `0x4201c95` sends asset, previous and current size, `book + 0x20`, the fourth argument, and the context to `0x4206f70`. With a non-null sink at `context + 0x18` and an absent or changed previous divisor, `0x4201cd1` sends the sink, copied 20-byte key, asset, and current divisor to `0x44831a0`.
- The live check resolves the four GOT slots (`0x64df770 -> 0x1680bd0`, `0x64df830 -> 0x1680c10`, `0x64e4ea8 -> 0x4524e40`, `0x64df9f0 -> 0x5c87d50`), verifies the `LazyLock` initializer (`0x1568de0`) and `Once` closure vtable (`0x63fe250`), and checks the bounds message and all four `Location` records (`base/src/l1_map/entry.rs:64:17`, `l1/src/perp_meta.rs:163:38`, `l1/src/qtys/mod.rs:834:1`, `library/std/src/sync/once.rs:219:20`).

## Reconstruction and limits

Names and business meanings are inferred from sibling packets `RE-007-node115-risk-position-close`, `RE-007-risk-netting-115`, `RE-007-node115-risk-adjust-size-42044d0` and `RE-007-node115-risk-set-margin-table-4204890`. The harness adapts the repository's MIT map entry subset and position layout. Binding the inserted deque index before the map permits the shared index load without custom LLVM flags, and capturing the existing divisor as `Option<NonZeroU32>` preserves both the pre-GVN divisor collapse and the exact notification check.

The helper implementations are test boundaries. The map keeps its supplied representation, default leverage comes from a fixture, the `LazyLock` static models the cold `Once::call` boundary, the count helper models zero crossings, and sinks record alerts and notifications. No callee equivalence, original compiler configuration, complete clearinghouse behavior or whole-node equivalence is claimed. Generated first-party `Location` paths and coordinates differ from the target; only references are bound. This packet changes no coverage registry or component gate. The captured node is only read.

## Evidence and replay

Change type is non-UI. See [offline.log](offline.log) for actual tool output and [evidence.json](evidence.json) for all per-operand bindings and raw differences. Rust 1.95.0 / LLVM 22.1.2, edition 2024, optimized PIC library, overflow checks on, 16 codegen units, zero custom LLVM arguments. The dependency-free crate forbids unsafe code. The verifier uses Python stdlib and repository tools.

`--rebuild` requires the full node in its repository path or via `HL_NODE_115_BIN`. It extracts the complete STT_FUNC, object RELA and the FDE selected by the corresponding `.eh_frame` relocation. `body.bin` retains the unmodified ET_REL bytes. Only compiler-emitted four-byte fields are placed from fixed destinations. With the full ELF present the verifier compares every byte directly; without it, `--check` reports a digest replay. Controls cover each literal and operand byte, shift, truncation, CFA, LSDA, missing relocation and four descriptor mutations.

```sh
export CARGO_BUILD_JOBS=1
P=research/work-items/RE-007-node115-risk-force-cross-42019b0
python3 -B "$P/verify.py" --rebuild --controls
python3 -B "$P/verify.py" --check --controls
python3 -B -m unittest tests/test_risk_force_cross_42019b0_115.py
cargo test --offline --locked --manifest-path "$P/harness/Cargo.toml"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
