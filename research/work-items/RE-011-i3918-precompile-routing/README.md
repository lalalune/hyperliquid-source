# RE-011-i3918-precompile-routing: Node #115 HyperEVM Read Precompile Routing, Provider & CoreWriter Formatter

- **Issue**: #3918 (`evm` — HyperEVM execution)
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Coordinate system**: ELF virtual addresses in `.text` (VA `0x140d000`, file offset `0x140d000`) verified against `work/index/node-115-fde.tsv`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (`--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj`, zero external dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation).

## Bounded Question

Can four disjoint first-party HyperEVM `.text` FDEs (`0x38be030`, `0x38be4a0`, `0x38be800`, `0x38c0450`) covering read precompile routing, precompile provider/address-set construction, and CoreWriter 5-decimal fixed-point formatting be reconstructed from independently authored safe Rust and matched byte-for-byte (modulo compiler ELF relocations) against node #115?

## Observed Matches (4 First-Party `evm` FDEs — 3,155 Bytes)

| Window ID | `.text` VA Range | Length | Raw-Equal | Relocs (Bytes) | Non-Reloc Diffs | CGU | Source |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `node115-fp-i3918-evm-format-scaled-1e5-38c0450` | `0x38c0450..0x38c0503` | 179 B | 159 B | 5 (20 B) | 0 | 1 | `routing.rs` |
| `node115-fp-i3918-evm-read-precompile-dispatcher-38be030` | `0x38be030..0x38be494` | 1,124 B | 1,036 B | 22 (88 B) | 0 | 1 | `routing.rs` |
| `node115-fp-i3918-evm-read-precompile-addresses-set-38be4a0` | `0x38be4a0..0x38be7f6` | 854 B | 620 B | 67 (268 B) | 0 | 16 | `provider.rs` |
| `node115-fp-i3918-evm-read-precompile-provider-ctor-38be800` | `0x38be800..0x38bebe6` | 998 B | 741 B | 70 (280 B) | 0 | 16 | `provider.rs` |
| **Total** | **4 disjoint FDEs** | **3,155 B** | **2,556 B** | **164 (656 B)** | **0** | — | — |

## Binary-Backed Structural Findings

1. **`format_scaled_1e5` (`0x38c0450..0x38c0503`, 179 B)**:
   - Companion to `core_writer_raw_action_parser` (`0x38bf120..0x38c044c`): splits `raw: u64` by `100_000` (`0x186a0`) and formats `"{whole}"` (`.rodata` `0x43b857`) when `frac == 0` or `"{whole}.{frac:0width$}"` with `width = 5` (`.rodata` `0x7a08ee`) otherwise, returning a wrapped `String`.
2. **`read_precompile_dispatcher` (`0x38be030..0x38be494`, 1,124 B)**:
   - Unrolled linear scan over the 21 contiguous 32-byte `.data.rel.ro` entries at `0x646e4e0..0x646e780` (`0x0800, 0x0813, 0x0801..=0x0812, 0x0814`), followed by `BTreeSet<[u8; 20]>::contains` through a borrowed `&BTreeSet<[u8; 20]>` at `[ctx + 0x38]`; disabled addresses return `Some(Err(PrecompileError::OutOfGas))` (niche discriminant `0x8000_0000_0000_0001`), enabled addresses dispatch via `entry.func`.
3. **`read_precompile_addresses_set` (`0x38be4a0..0x38be7f6`, 854 B)**:
   - Clones the 40-byte standard `HashSet<Address, FixedSeedBuildHasher>` from `self.inner + 0x28`, runs `hashbrown`/`std::HashSet::extend` capacity check (`21` if empty else `11`, calling `RawTableInner::reserve_rehash` on overflow), and inserts all 21 read precompile addresses with clean unwind drop pad.
4. **`read_precompile_provider_ctor` (`0x38be800..0x38bebe6`, 998 B)**:
   - Maps `SpecId` (0..14) via `.rodata` byte table `0x7a1784` (`[0,0,0,0,1,1,2,3,3,3,3,4,5,6,6]`) to 7 `OnceLock<StdPrecompiles>` slots (`0x60` B each at `0x64fe070`), clones the 40-byte address set, extends with all 21 read precompile addresses, and copies the 88-byte context payload into the 144-byte `PrecompileProvider`.

## Negative Controls & Limitations

- All 4 negative controls pass in `rebuild.py` and `tests/test_evm_i3918_precompile_routing_115.py`:
  - `NC1_bitflip_non_reloc_byte_rejected`: 1-bit flip in any non-relocation byte fails `relocation_qualified`.
  - `NC2_truncated_body_rejected`: truncating any candidate body by 1 byte raises `ValueError`.
  - `NC3_shifted_target_va_rejected`: shifting target VA by +16 bytes fails `relocation_qualified`.
  - `NC4_corrupted_relocation_offset_rejected`: shifting relocation offsets by +1 fails.
- **Limitations**: All 164 compiler relocations remain unplaced in this batch (PC32 static table refs, PLT32 calls, and GOTPCREL/GOTPCRELX slots). Individual 21 read precompile callback bodies (`0x38df640..0x38ea5b4`, 43,321 B), `CoreWriter`, dual-block builders, and relocation placement remain open for subsequent batches; `evm` `identity` gate remains `false`.

## Offline Replay & Verification

```bash
(cd research/work-items/RE-011-i3918-precompile-routing && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-011-i3918-precompile-routing/rebuild.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_evm_i3918_precompile_routing_115.py
```
