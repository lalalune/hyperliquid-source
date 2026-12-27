# RE-007 (#3916) · Node #115 position balance debit at `0x4203d00`

Component `risk`, Linux x86-64. This packet asks whether the complete signed balance debit, including insertion and both notification boundaries, can be reproduced from safe Rust. The target is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `583c398321862fd0ee66628430f8a365259fa148`. All addresses are linked virtual addresses and intervals are half open.

## Result

| Measurement | Observation |
| --- | --- |
| Target and STT_FUNC | `0x4203d00..0x42040ea`, file offset `0x4202d00`, 1002 / 1002 bytes |
| Raw agreement | 948 / 1002 bytes |
| Non-relocation agreement | 942 / 942 bytes (100.00%), zero differences |
| RELA | 6 PLT32, 5 PC32, 4 GOTPCREL, all 15 operands bound |
| Unwind | FDE `0xe88fb4` (80 bytes, length `0x4c`), header index 75614, CIE `0xca6ed8`, identical CFA including padding, peak rsp+336, NO-LSDA |
| Direct caller | `0x44776fd` in `0x44770f0..0x4477927` |
| Target body SHA-256 | `877e8051a56abaeaf6660e3fc96383d232ce6c4c2eda516f297e8c5dd991503b` |
| Object body SHA-256 | `95b857007b6919566e13e09bb5093ceeab3aa77a6a7c81123333cc017769f94a` |

## Observations

- The first four direct calls go to entry lookup `0x3cd25c0`, default leverage `0x420adb0`, B-tree vacant insertion `0x3708e80` and deque insertion `0x4546900`. The existing record contributes its size at +0x10 and divisor at +4. A new record contributes zero for both old values. Insertion requires the quotient of asset / 10,000 to equal the word at metadata +0x50 and the remainder to be in range. A 32-byte metadata element supplies the u32 at +0x18 for record +0x38.
- At `0x4203e88` and `0x4203f7b` the occupied and vacant paths load the seventh argument by reference. Tag 1 subtracts the signed amount from row +8. The other arm subtracts it from the sixth argument by reference. Negative amounts therefore credit the selected balance. Overflow reports code zero via `0x4524e40` and saturates at the corresponding i64 limit. Neither arm writes the size or funding words.
- The call at `0x4203fdc` sends asset, previous and current size, book +0x20, the fourth argument and the context to `0x4206f70`. With a non-null sink at context +0x18 and a zero or changed old divisor, `0x4204018` sends the sink, copied 20-byte key, asset and current divisor to `0x44831a0`.
- The live check resolves the three GOT slots to `0x1680bd0`, `0x1680c10` and `0x4524e40`. It checks the bounds message and Location records for `base/src/l1_map/entry.rs:64:17`, `l1/src/perp_meta.rs:163:38` and `l1/src/qtys/impl_ntl.rs:70:1`.

## Reconstruction and limits

Names and business meanings are inferred from the sibling packets `RE-007-node115-risk-position-close`, `RE-007-risk-netting-115` and `RE-007-node115-risk-leverage-update`. The harness and verifier adapt the MIT sibling size-adjustment packet at `042113997e03ac6496766d683555073e247bb756` and the repository's MIT map entry subset and position layout. Binding the inserted deque index before the map permits the shared index load. The match reads the amount in both entry arms. A full-width mode field preserves the two dword tag comparisons. The cold return for an unchanged nonzero divisor recovers the register saves around the cash subtraction. This hint makes no claim about observed branch frequency. The additional entry consumers model compilation context.

The comparison recovers a complete function where `RE-001-node115-loc-edge-4204064` previously identified the metadata failure edge. The first equal-length candidate with both amount reads still differed in 12 non-relocation bytes.

The helper implementations are test boundaries. The map keeps its supplied representation. Default leverage comes from a fixture, the count helper models zero crossings, and sinks record alerts and notifications. No callee equivalence, original compiler configuration, complete clearinghouse behavior or whole-node equivalence is claimed. The generated Location paths and coordinates differ from the target. Only the references are bound. This packet changes no coverage registry or component gate. The captured node is only read.

## Evidence and replay

Change type is non-UI. See [offline.log](offline.log) for actual tool output and [evidence.json](evidence.json) for all per-operand bindings and raw differences. Rust 1.95.0 / LLVM 22.1.2, edition 2024, optimized PIC library, overflow checks on, 16 codegen units, no custom LLVM arguments. The dependency-free crate forbids unsafe code. The verifier uses Python stdlib and repository tools.

`--rebuild` requires the full node in its repository path or via `HL_NODE_115_BIN`. It extracts the complete STT_FUNC, object RELA and the FDE selected by the corresponding .eh_frame relocation. `body.bin` retains the unmodified ET_REL bytes. Only compiler-emitted four-byte fields are placed from fixed destinations. The resulting digest must match the captured body. With the full ELF present the verifier also compares every byte directly. Without it, `--check` reports a digest replay. Controls cover each literal and operand byte, shift, truncation, CFA, LSDA, missing relocation and four descriptor mutations.

```sh
export CARGO_BUILD_JOBS=1
P=research/work-items/RE-007-node115-risk-debit-4203d00
nice -n 10 python3 -B "$P/verify.py" --rebuild --controls
python3 -B "$P/verify.py" --check --controls
python3 -B -m unittest tests/test_risk_debit_4203d00_115.py
nice -n 10 cargo test --offline --locked --manifest-path "$P/harness/Cargo.toml"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
