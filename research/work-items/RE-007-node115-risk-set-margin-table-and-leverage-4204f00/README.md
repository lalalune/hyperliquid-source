# RE-007 (#3916) · Node #115 position margin table and leverage update at `0x4204f00`

Component `risk`, Linux x86-64. This packet asks whether the complete margin table and leverage update on a position book, including vacant-entry insertion and inlined nonzero-position counting, can be reproduced from safe Rust. The target is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `3a2ab957b183a2955a8848616ff36a956d078d9c`. All addresses are linked virtual addresses and intervals are half open.

## Result

| Measurement | Observation |
| --- | --- |
| Target and STT_FUNC | `0x4204f00..0x42051ca`, file offset `0x4203f00`, 714 / 714 bytes |
| Raw agreement | 681 / 714 bytes |
| Non-relocation agreement | 678 / 678 bytes (100.00%), zero differences |
| RELA | 4 PLT32, 3 PC32, 2 GOTPCREL, all 9 operands bound |
| Unwind | FDE `0xe89140` (72 bytes, length `0x44`), header index 75619, CIE `0xca6ed8`, identical CFA including padding, peak rsp+288, NO-LSDA |
| Direct caller | `0x447cbc2` in `0x447c7d0..0x447d1cc` |
| Target body SHA-256 | `c78a960bcf1b1100c90a7022efc629d690e8a951d3f979ddcb11ad9f1dd43632` |
| Object body SHA-256 | `53d64124c09fefe1d0f3f3e27311b8ba68e5febc1a5469dba49ea6e522688824` |

## Observations

- The four direct calls go to entry lookup `0x3cd25c0`, default leverage `0x420adb0`, B-tree vacant insertion `0x3708e80` and deque insertion `0x4546900`. On an occupied row the function records whether the existing size at `+0x10` is nonzero; on a miss it resolves the default leverage and metadata margin table ID (`asset / 10000 == meta.pdi`, `meta.universe[asset % 10000].table` at `+0x18`), inserts the zero-size position, and sets the prior nonzero flag to false.
- At `0x4205123..0x4205131` the function writes the caller's table ID (`*table`) to record `+0x38` and updates the leverage divisor (`*leverage`) at `+0x04` while keeping the cross/isolated discriminant at `+0x00` and isolated `raw_usd` at `+0x08` unchanged.
- At `0x4205132..0x4205177` the inlined nonzero-position counter increments `book.count` at `+0x20` with saturation on a `0 -> nonzero` transition and decrements `book.count` when nonzero on a `nonzero -> 0` transition (matching the out-of-line `0x4206f70` resize helper with `other = None`).
- The live check resolves GOT slots to `0x1680bd0` and `0x1680c10`. It checks the bounds message and Location records for `base/src/l1_map/entry.rs:64:17` and `l1/src/perp_meta.rs:163:38`.

## Reconstruction and limits

Names and business meanings are inferred from sibling packets `RE-007-node115-risk-set-margin-table-4204890` and `RE-007-node115-risk-adjust-size-42044d0`. The harness adapts the repository's MIT map entry subset and position layout. Passing the mutation closure into `modify_position` preserves pointer dereferenceability and enum range metadata, while factoring `update_nonzero_count` with its optional side-map argument matches the inlining boundary of `0x4206f70` with `other = None`.

The helper implementations are test boundaries. The map keeps its supplied representation and default leverage comes from a fixture. No callee equivalence, original compiler configuration, complete clearinghouse behavior or whole-node equivalence is claimed. The generated Location paths and coordinates differ from the target; only the references are bound. This packet changes no coverage registry or component gate. The captured node is only read.

## Evidence and replay

Change type is non-UI. See [offline.log](offline.log) for actual tool output and [evidence.json](evidence.json) for all per-operand bindings and raw differences. Rust 1.95.0 / LLVM 22.1.2, edition 2024, optimized PIC library, overflow checks on, 16 codegen units, no custom LLVM arguments. The dependency-free crate forbids unsafe code. The verifier uses Python stdlib and repository tools.

`--rebuild` requires the full node in its repository path or via `HL_NODE_115_BIN`. It extracts the complete STT_FUNC, object RELA and the FDE selected by the corresponding `.eh_frame` relocation. `body.bin` retains the unmodified ET_REL bytes. Only compiler-emitted four-byte fields are placed from fixed destinations. The resulting digest must match the captured body. With the full ELF present the verifier also compares every byte directly. Without it, `--check` reports a digest replay. Controls cover each literal and operand byte, shift, truncation, CFA, LSDA, missing relocation and four descriptor mutations.

```sh
export CARGO_BUILD_JOBS=1
P=research/work-items/RE-007-node115-risk-set-margin-table-and-leverage-4204f00
python3 -B "$P/verify.py" --rebuild --controls
python3 -B "$P/verify.py" --check --controls
python3 -B -m unittest tests/test_risk_set_margin_table_and_leverage_4204f00_115.py
cargo test --offline --locked --manifest-path "$P/harness/Cargo.toml"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
