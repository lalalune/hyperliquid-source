# RE-010 (#3919) · Node #115 `exchange` unique `.rodata` and `.rela.dyn` GOT placements

Component: `exchange` (GitHub issue #3919).
Target binary: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node` (`105,896,032` bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are unrebased ELF virtual addresses. No captured binary is executed.

## Question

Across existing relocation-qualified first-party `exchange` windows in `research/byte-windows.json`,
which relocations resolve uniquely from independent ELF `.rela.dyn` dynamic entries and unique `.rodata`
constant/literal bytes without reading target displacements as an oracle?

## Independent derivation rules

[rebuild.py](rebuild.py) performs a deterministic double offline clean-room rebuild (`rustc +1.95.0`,
`--offline`, zero byte transplantation) of all five upstream Rust source sets (`RE-001-node115-first-party-debug-wave1-census/main.rs`,
`RE-007-node115-stream-e2-logic-byte-matches/lib.rs`, `src/exchange` via `--locked`, `RE-010-node115-exchange-utilization`,
and `RE-010-node115-exchange-outcome-layout`), verifies both builds agree byte-for-byte with every archived
unplaced compiler body, and derives placement destinations strictly from:

1. **Unique `.rela.dyn` GOT slots** (verified against `.dynsym`/`.dynstr` and `research/byte-windows.json`):
   - `0x64dfaf8` (`__udivti3`): sole `R_X86_64_RELATIVE` slot with addend `0x63efec0` (`compiler-builtins __udivti3`), placed at 25 sites across 6 `bole_reserve` FDEs.
   - `0x64e4ea8` (`report`): sole `R_X86_64_RELATIVE` slot with addend `0x4524e40`, placed at 9 sites across `equity` (`0x36a0040`) and 5 `outcome-layout` FDEs.
   - `0x64dfb50` (`memcmp`): sole `R_X86_64_GLOB_DAT` slot bound to `memcmp@GLIBC_2.2.5`, placed at 3 sites across 3 `outcome-layout` FDEs.
2. **Unique 16-byte `.rodata` float constants**:
   - `0x451210` (`LCPI0`) and `0x450170` (`LCPI1`) in `ReserveRecord::yearly_borrow_rate_f64` (`0x36a0d80`): each compiler-emitted `.rodata.cst16` 16-byte constant occurs exactly once in `.rodata` (2 sites placed).
3. **Unique `.rodata` `Visitor::expecting` UTF-8 literals**:
   - Across the 151 `exchange` `debug-wave1` `Visitor::expecting` FDEs, excluding Serde's `visit_seq` `" with "` suffix yields **124** literals with a unique occurrence in `.rodata` (`124` sites placed; all `27` multi-occurrence literals are skipped and recorded under `skipped_multi_occurrence_debug_anchors`).

## Results

| Group | Upgraded windows | Bytes | Relocations placed | Residual relocations | Raw-equal bytes (before -> after) | 100% raw-equal windows |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `bole_reserve` (`0x369ff10`, `0x36a0040`, `0x36a08b0`, `0x36a09f0`, `0x36a0b30`, `0x36a0d80`) | 6 | 2,540 | 31 | 6 | 2,392 -> 2,516 | 3 (`0x369ff10`, `0x36a08b0`, `0x36a0b30`) |
| `outcome-layout` (`0x2c26590`, `0x2c267b0`, `0x2c269b0`, `0x555d0a0`, `0x555d150`) | 5 | 1,843 | 8 | 10 | 1,775 -> 1,805 | 0 |
| `debug-wave1` `Visitor::expecting` (`exchange`) | 124 | 3,100 | 124 | 0 | 2,604 -> 3,100 | 124 |
| **Total** | **135** | **7,483** | **163** | **16** | **6,771 -> 7,421 (+650)** | **127** |

- Every upgraded entry preserves its original `research/byte-windows.json` registration verbatim under `prior_candidate`.
- All 127 fully placed FDEs carry `relocations: null` and match `artifacts/node/115/hl-node` 100.00% raw byte-for-byte.
- Across the `exchange` component (`283` windows / `55,010` bytes), staged `tools/byte_progress.py::load_coverage` confirms `raw_equal_windows` rises from `0/283` to `127/283`, `raw_equal_bytes` rises from `49,695` to `50,345` (`+650`), and `relocation_bytes` drops from `5,736` to `5,084` (`-652`).
- This packet changes no coverage extent, adds no new FDE range, and leaves `exchange` `identity=false`.

## Residual gaps (honestly kept open)

- **16 residual relocations** inside the 8 partially placed business-logic FDEs remain zero-filled in [linked-code.bin](linked-code.bin) and masked in [linked-comparison.json](linked-comparison.json):
  - 2× non-unique 8-byte `1e14_f64` `.rodata` constant (`0x459378`, 13 `.rodata` hits) in `0x36a09f0` and `0x36a0d80`.
  - 4× `l1/src/qtys/impl_wei.rs:6:1` `Location` loads (`0x6487478`) in `0x36a0040`.
  - 5× `l1/src/exchange/impl_outcome.rs:355:50` `Location` loads (`0x644d798` / `0x64aa4e8`) and 5× BTreeMap insertion helper calls (`0x26dc590` / `0x51d3200`) across the 5 `outcome-layout` FDEs.
- **27 multi-occurrence** `debug-wave1` `exchange` `Visitor::expecting` anchors remain untouched.
- Unmatched first-party `exchange` FDEs, remaining relocation placements, data/vtable/unwind integration, and whole-component `identity` remain open.

## Controls & offline verification

- **163/163** `+8`-byte displacement shifts (one per placed relocation) fail `byte_progress.compare`.
- **135/135** single-bit target corruptions fail `byte_progress.compare`.
- **135/135** placement reversals (zeroing placed 4-byte fields) recover the exact archived unplaced compiler body SHA-256.
- Deterministic double build (`rep_a` vs `rep_b`) verified with `rustc 1.95.0 (59807616e 2026-04-14)`. See [offline.log](offline.log).

```bash
(cd research/work-items/RE-010-i3919-exchange-rodata-got-placements && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 tools/verify_packets.py research/work-items/RE-010-i3919-exchange-rodata-got-placements
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_exchange_i3919_rodata_got_placements_115.py tests/test_first_party_debug_wave1_census_115.py tests/test_first_party_wave4_consolidation_115.py
```
