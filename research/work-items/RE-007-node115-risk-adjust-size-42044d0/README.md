# RE-007 (#3916) · Node #115 position size adjustment at `0x42044d0`

Component `risk`, Linux x86-64. This packet asks whether the complete signed size adjustment, including insertion and both notification boundaries, can be reproduced from safe Rust. The target is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `6f45bd37d937472960d99921295f1b1044802b6f`. All addresses are linked virtual addresses and intervals are half open.

## Result

| Measurement | Observation |
| --- | --- |
| Target and STT_FUNC | `0x42044d0..0x4204882`, file offset `0x42034d0`, 946 / 946 bytes |
| Raw agreement | 900 / 946 bytes |
| Non-relocation agreement | 894 / 894 bytes (100.00%), zero differences |
| RELA | 6 PLT32, 4 PC32, 3 GOTPCREL, all 13 operands bound |
| Unwind | FDE `0xe89054` (76 bytes, length `0x48`), header index 75616, CIE `0xca6ed8`, identical CFA including padding, peak rsp+336, NO-LSDA |
| Direct caller | `0x4474f69` in `0x4473d10..0x44770e5` |
| Target body SHA-256 | `3beb23a2fbe2e408cb707ebccdcfc22e7c7fcdc0d4aecc2bd5f20e52a3448ebc` |
| Object body SHA-256 | `22e978448b977dc2ca9328e2ae5b903abfbbf41dce813d471a982150b9e75ba7` |

## Observations

- The first four direct calls go to entry lookup `0x3cd25c0`, default leverage `0x420adb0`, B-tree vacant insertion `0x3708e80` and deque insertion `0x4546900`. The existing record contributes its size at +0x10 and divisor at +4. A new record contributes zero for both old values. Insertion requires the quotient of asset / 10,000 to equal the word at metadata +0x50 and the remainder to be in range. A 32-byte metadata element supplies the u32 at +0x18 for record +0x38.
- At `0x420473a` the sixth argument supplies a signed delta by reference. Overflow calls the report sink and saturates to the signed 64-bit limit. An unchanged result leaves the two words at +0x20 and +0x28 intact, including when already saturated. A change clears +0x28. A signum change, including transitions through zero, also clears +0x20. The result is stored at +0x10.
- The call at `0x420482f` sends asset, previous and current size, book +0x20, the fourth argument and the context to `0x4206f70`. With a non-null sink at context +0x18 and a zero or changed old divisor, `0x420486b` sends the sink, copied 20-byte key, asset and current divisor to `0x44831a0`.
- The live check resolves the three GOT slots to `0x1680bd0`, `0x1680c10` and `0x4524e40`. It checks the bounds message and Location records for `base/src/l1_map/entry.rs:64:17`, `l1/src/perp_meta.rs:163:38` and `l1/src/qtys/impl_sz.rs:39:1`.

## Reconstruction and limits

Names and business meanings are inferred from the sibling packets `RE-007-node115-risk-position-close`, `RE-007-risk-netting-115` and `RE-007-node115-risk-leverage-update`. The harness adapts the repository's MIT map entry subset and position layout. Binding the inserted deque index before the map permits the shared index load. Writing size in each sign branch preserves the observed spill reload. The additional entry consumers model compilation context.

The helper implementations are test boundaries. The map keeps its supplied representation. Default leverage comes from a fixture, the count helper models zero crossings, and sinks record alerts and notifications. No callee equivalence, original compiler configuration, complete clearinghouse behavior or whole-node equivalence is claimed. The generated Location paths and coordinates differ from the target. Only the references are bound. This packet changes no coverage registry or component gate. The captured node is only read.

## Evidence and replay

Change type is non-UI. See [offline.log](offline.log) for actual tool output and [evidence.json](evidence.json) for all per-operand bindings and raw differences. Rust 1.95.0 / LLVM 22.1.2, edition 2024, optimized PIC library, overflow checks on, 16 codegen units, no custom LLVM arguments. The dependency-free crate forbids unsafe code. The verifier uses Python stdlib and repository tools.

`--rebuild` requires the full node in its repository path or via `HL_NODE_115_BIN`. It extracts the complete STT_FUNC, object RELA and the FDE selected by the corresponding .eh_frame relocation. `body.bin` retains the unmodified ET_REL bytes. Only compiler-emitted four-byte fields are placed from fixed destinations. The resulting digest must match the captured body. With the full ELF present the verifier also compares every byte directly. Without it, `--check` reports a digest replay. Controls cover each literal and operand byte, shift, truncation, CFA, LSDA, missing relocation and four descriptor mutations.

```sh
export CARGO_BUILD_JOBS=1
P=research/work-items/RE-007-node115-risk-adjust-size-42044d0
python3 -B "$P/verify.py" --rebuild --controls
python3 -B "$P/verify.py" --check --controls
python3 -B -m unittest tests/test_risk_adjust_size_42044d0_115.py
cargo test --offline --locked --manifest-path "$P/harness/Cargo.toml"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
