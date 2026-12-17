# RE-009 · Node #115 `storage` Independent Relocation Placements (Wave 1: 29 First-Party FDEs -> 100% Raw-Equal)

- **Component**: `storage` (Issue `#3910`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node` (release `#115`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Claim status**:
  - **Observation**: All 29 targeted first-party `storage` windows (`6,858 B`) match `artifacts/node/115/hl-node` `.text` bytes 100.00% raw-equal (`SHA-256` identical) once their 44 `R_X86_64_PC32` `.rodata` displacements are independently derived and written into the existing clean-room rebuilt object bytes.
  - **Inference**: Each window's target `.rodata` address is determined uniquely by the static string/table contents without reading target window displacements.
  - **Unresolved / Excluded**: The remaining 37 non-raw-equal `storage` windows (containing `.got`/`.plt`/`.data.rel.ro`/`.text` relocations) and unmatched `db/src` lifecycle FDEs remain open. No component gate flip is requested here (`identity` remains `false`).
- **Execution boundary**: Static ELF analysis and relocation placement only. No captured binary is executed. Zero byte transplantation.

## Independent Derivation (Zero Native-Displacement Reading)

Every one of the **44** placed `R_X86_64_PC32` relocation fields is independently derived from `.rodata` without reading target window displacements:

| Category | Windows | Bytes | Relocations Placed | Independent Derivation Basis |
| --- | ---: | ---: | ---: | --- |
| `visitor_expecting` (`EvmDbSerde` ×3, `DbAccountInfo` ×1, `IndexedArtifactSerde` ×2, `NodeArtifact` ×2, `EvmDbSerde::NoEvmDb` ×3, `FileSnapshotRequest::L4Snapshots` ×1, `EvmArchiveBlock` ×2) | 14 | 350 B | 14 `PC32` | Unique 1-hit `.rodata` singleton per label (excluding `' with '` element-count suffixes) |
| `archive_field_visitor` (`EvmArchiveBlock` + `TxLegacyWire`/`TxEip2930Wire`/`TxEip1559Wire`/`TxEip4844Wire`/`TxEip7702Wire` `visit_bytes`/`visit_str`) | 11 | 6,332 B | 22 `PC32` | Blind `.rodata` instruction-boundary jump-table scan (11/11 unique 1-hit tables validated against instruction offsets of our own rebuilt source bytes) + 11 unique 16-byte-aligned `.rodata.cst16` (`0x44f000..0x458000`) SIMD chunk matches |
| `enum_debug_fmt` (`DbKind::fmt` ×2, `RocksDbShard::fmt` ×2) | 4 | 176 B | 8 `PC32` | Blind `.rodata` scan for exact u64 length table immediately followed by PC-relative i32 name-offset table resolving every variant string (`29` `DbKind` variants, `3` `RocksDbShard` variants), paired monotonically across the 2 CGU copies |
| **Total** | **29** | **6,858 B** | **44 `PC32`** | **29/29 100.00% raw-equal (`+175` raw-equal bytes)** |

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-i3910-storage-relocations-raw-equal/rebuild.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest discover -s tests -p test_storage_i3910_relocations_115.py -v
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_packets.py
```

## Evidence & Implementation Comparison

- **Coordinate system**: ELF virtual addresses (`start`..`end`) mapped via `.text` section header offset; `.rodata` addresses mapped via `.rodata` section header offset.
- **Source inputs**: Existing first-party clean-room rebuilt bytes registered in `research/byte-windows.json` (no normalization masks on output `placed.bin`; 0 differing bytes across all 6,858 bytes).
- **Raw supporting files committed alongside**: `rebuild.py`, `placed.bin` (`6,858 B`), `comparison.json`, `MANIFEST.sha256`.
- **Negative / corruption controls**:
  - `+8 B` displacement shift on all 44 placed relocations (`44/44` mismatch detected),
  - `+4 B` jump-table base shift on all 11 jump-table relocations (`11/11` mismatch detected),
  - 1-bit flip on all 29 placed windows (`29/29` mismatch detected),
  - Byte reversal on all 29 placed windows (`29/29` mismatch detected).

## Results and Limitations

- **Metrics**: `29 / 29` targeted windows (`6,858 / 6,858 B` = `100.00%` raw-equal; `+175` newly raw-equal bytes over `6,683 B` prior raw-equal bytes; `44 / 44` relocations placed with `0` mismatches).
- **Gate status**: No gate change requested. Remaining 37 non-raw-equal `storage` windows and unmatched `db/src` FDEs remain tracked under Issue `#3910`.
