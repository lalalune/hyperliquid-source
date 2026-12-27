# RE-007 (#3916) · Node #115 position margin table assignment at `0x4204890`

Component `risk`, Linux x86-64. This packet asks whether the complete margin table assignment, including insertion and both notification boundaries, can be reproduced from safe Rust. The target is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `6f45bd37d937472960d99921295f1b1044802b6f`. All addresses are linked virtual addresses and intervals are half open.

## Result

| Measurement | Observation |
| --- | --- |
| Target and STT_FUNC | `0x4204890..0x4204b7c`, file offset `0x4203890`, 748 / 748 bytes |
| Raw agreement | 710 / 748 bytes |
| Non-relocation agreement | 704 / 704 bytes (100.00%), zero differences |
| RELA | 6 PLT32, 3 PC32, 2 GOTPCREL, all 11 operands bound |
| Unwind | FDE `0xe890a0` (80 bytes, length `0x4c`), header index 75617, CIE `0xca6ed8`, identical CFA including padding, peak rsp+320, NO-LSDA |
| Direct caller | `0x447e550` in `0x447df40..0x447e7b7` |
| Target body SHA-256 | `0a6c0db0d4c2f6331e3e7efa4a3d2995837db1ceae7e790ec124436467ca4a18` |
| Object body SHA-256 | `6c4b3cfe7be0b4ae6b2ec87096b6165c82dcb36d49ea428c8750930e60ae8b7e` |

## Observations

- The first four direct calls go to entry lookup `0x3cd25c0`, default leverage `0x420adb0`, B-tree vacant insertion `0x3708e80` and deque insertion `0x4546900`. The existing record contributes its size at +0x10 and divisor at +4. A new record contributes zero for both old values. Insertion requires the quotient of asset / 10,000 to equal the word at metadata +0x50 and the remainder to be in range. A 32-byte metadata element supplies the u32 at +0x18 for record +0x38.
- At `0x4204ace` the function reloads its sixth argument, dereferences it as a u32 and writes the result at record +0x38. This overwrites the metadata table ID on a miss. Both paths keep the current leverage and size. The target reads the old divisor separately on a hit.
- The call at `0x4204ae7` sends asset, previous and current size, book +0x20, the fourth argument and the context to `0x4206f70`. With a non-null sink at context +0x18 and a zero or changed old divisor, `0x4204b23` sends the sink, copied 20-byte key, asset and current divisor to `0x44831a0`. For an occupied row the divisor is unchanged, so the zero case matters.
- The live check resolves GOT slots to `0x1680bd0` and `0x1680c10`. It checks the bounds message and Location records for `base/src/l1_map/entry.rs:64:17` and `l1/src/perp_meta.rs:163:38`.

## Reconstruction and limits

Names and business meanings are inferred from the sibling packets `RE-007-node115-risk-position-close`, `RE-007-risk-netting-115` and `RE-007-node115-risk-leverage-update`. The harness adapts the repository's MIT map entry subset and position layout. Binding the inserted deque index before the map permits the shared index load. The additional entry consumers model compilation context.

The helper implementations are test boundaries. The map keeps its supplied representation. Default leverage comes from a fixture, the count helper models zero crossings, and the sink records notifications. No callee equivalence, original compiler configuration, complete clearinghouse behavior or whole-node equivalence is claimed. The generated Location paths and coordinates differ from the target. Only the references are bound. This packet changes no coverage registry or component gate. The captured node is only read.

## Evidence and replay

Change type is non-UI. See [offline.log](offline.log) for actual tool output and [evidence.json](evidence.json) for all per-operand bindings and raw differences. Rust 1.95.0 / LLVM 22.1.2, edition 2024, optimized PIC library, overflow checks on, 16 codegen units, no custom LLVM arguments. The dependency-free crate forbids unsafe code. The verifier uses Python stdlib and repository tools.

`--rebuild` requires the full node in its repository path or via `HL_NODE_115_BIN`. It extracts the complete STT_FUNC, object RELA and the FDE selected by the corresponding .eh_frame relocation. `body.bin` retains the unmodified ET_REL bytes. Only compiler-emitted four-byte fields are placed from fixed destinations. The resulting digest must match the captured body. With the full ELF present the verifier also compares every byte directly. Without it, `--check` reports a digest replay. Controls cover each literal and operand byte, shift, truncation, CFA, LSDA, missing relocation and four descriptor mutations.

```sh
export CARGO_BUILD_JOBS=1
P=research/work-items/RE-007-node115-risk-set-margin-table-4204890
python3 -B "$P/verify.py" --rebuild --controls
python3 -B "$P/verify.py" --check --controls
python3 -B -m unittest tests/test_risk_set_margin_table_4204890_115.py
cargo test --offline --locked --manifest-path "$P/harness/Cargo.toml"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
