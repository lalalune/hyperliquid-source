# RE-011 · Node #115 `evm-rpc` `drop_in_place::<Vec<Vec<[u8; 256]>>>` — Clean-Room `rustc 1.95.0` Exact Byte Reconstruction (+256 B -> 100% Raw-Equal)

- **Issue**: `#3922` (`evm-rpc`, `evm_rpc/*`)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0` (`--edition=2021 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1 -C lto=off --emit=obj`), `#![forbid(unsafe_code)]`, `tikv-jemallocator = "=0.6.0"`, deterministic double-build.
- **Execution boundary**: Static ELF comparison and clean-room Rust compilation only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Reconstructs **2** previously unmatched, strictly non-overlapping `evm-rpc` CGU copies of `core::ptr::drop_in_place::<Vec<Vec<[u8; 256]>>>` (`0x14528e0`, `0x29f2cc0` = **+256 B**, `0` non-relocation diffs) and resolves all **4/4** `GOTPCREL` relocations (`_rjem_sdallocx@got` `0x64df4a0`, recovered from non-`evm-rpc` `orderbook` witness `node115-fp-serde-23bc530`) to **256/256 B (100.00% raw-equal)**. `identity` gate remains `false`.

## Reconstructed FDEs (2/2 Newly Matched, 100% Raw-Equal)

| Window ID | `.text` VA Range | Size | Unlinked Raw-Eq | Non-Reloc Diffs | Placed Relocs | Placed Raw-Eq |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `node115-fp-i3922-evm-rpc-vec-vec-drop-14528e0` | `0x14528e0..0x1452960` | 128 B | 120 B | 0 | 2 `GOTPCREL` | **128 / 128 B** |
| `node115-fp-i3922-evm-rpc-vec-vec-drop-29f2cc0` | `0x29f2cc0..0x29f2d40` | 128 B | 120 B | 0 | 2 `GOTPCREL` | **128 / 128 B** |
| **Total** | | **256 B** | **240 B** | **0** | **4** | **256 / 256 B** |

## Negative Controls & Cross-Host Determinism

- **Deterministic double-build (`--double-build`)**: compiles twice with `cargo +1.95.0 rustc --release --offline --locked` and confirms identical object bytes.
- **Reversibility (2/2)**, **+8 displacement shift (4/4)**, **1-bit body flip (2/2)**, target SHA-256 check.
- **Cross-host & `-O` safety**: zero runtime version strings in `comparison.json`; all checks raise `RuntimeError` under `python3 -O`.

## Reproduce & Verify

```bash
(cd research/work-items/RE-011-i3922-evm-rpc-vec-vec-drop-raw-equal-115 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-011-i3922-evm-rpc-vec-vec-drop-raw-equal-115/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_evm_rpc_i3922_vec_vec_drop_raw_equal_115.py
```
