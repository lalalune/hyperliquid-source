# RE-007-i3916-risk-clearinghouse-rmp-4481b40

Part of #3916. No gate change.

Clean-room MIT Rust rebuild of both MessagePack (`rmp-serde`) `<Clearinghouse as serde::Serialize>::serialize` monomorphizations in Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), strictly read-only and verified 100% offline with stock `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO (`opt-level = 3`, `codegen-units = 16`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`).

## Matched Windows (`+3,560 B`, 2/2 exact FDEs, 0 non-relocation diffs, 2/2 unwind `equal`)

| Start VA | End VA | Size (B) | Writer | Reloc slots | Non-reloc equal | `.rodata` literals | Unwind | FDE / LSDA (B) | Unwind digest |
| --- | --- | ---: | --- | ---: | ---: | ---: | --- | ---: | --- |
| `0x4481380` | `0x4481b3a` | 1978 | `rmp_serde::Serializer<Vec<u8>, DefaultConfig>` | 60 (unlinked `00000000`) | 1738/1738 (0 diffs) | 17 | `equal` | 76 / 0 | `a7257a765edde736` |
| `0x4481b40` | `0x448216e` | 1582 | `rmp_serde::Serializer<&mut FallibleWriter<Vec<u8>>, DefaultConfig>` | 61 (unlinked `00000000`) | 1338/1338 (0 diffs) | 21 | `equal` | 76 / 0 | `03447bfa05edcb52` |

Both functions serialize the same 19-field `Clearinghouse` struct (`size = 0x510`, compile-time `offset_of!` verified across all 25 field and nested `UserStates` / `OpenOrderTracker` offsets). Dual clean offline rebuilds in independent `CARGO_TARGET_DIR` directories produce byte-identical `bodies.bin` (`1dba261bd5af6da781c614c733099de64b80877233fd3cbffb7998bf9aebd952`), relocations, and `.eh_frame` records (`pass A == pass B`).

## Coverage Delta (baseline `origin/main` `cc67a3883246` / `research/catalogue/byte-coverage.json`)

- `components.risk`: `1,001,060 B` (`958` windows, `955` relocation-qualified) -> **`1,004,620 B` (`960` windows, `957` relocation-qualified)** (`+3,560 B`, `+2` windows)
- `totals.node115`: `79,059,062 B` (`134,542` windows, `134,524` relocation-qualified) -> **`79,062,622 B` (`134,544` windows, `134,526` relocation-qualified)** (`+3,560 B`, `+2` windows)
- `research/byte-windows.json`: registered `research/byte-windows/risk-clearinghouse-rmp-4481b40-115.json` with 3 `evidence_sha256` pins and `0` numeric overlaps across all shards.
- `research/progress.json`: unchanged (`No gate change.`).

## Verification

```sh
python3 research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40/verify.py --rebuild --check --self-test
python3 research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40/register.py --check
(cd research/work-items/RE-007-i3916-risk-clearinghouse-rmp-4481b40 && sha256sum -c MANIFEST.sha256)
python3 -m unittest -v tests/test_risk_clearinghouse_rmp_4481b40_115.py tests.test_committed_evidence_text.CommittedEvidenceText.test_controls
make doctor
make verify
```
