# RE-011 · Node #115 `alloy-primitives` `LogData` Destructors (`evm`, 15 FDEs, +855 B -> 100% Raw-Equal)

- **Issue**: `#3918` (`evm` — strictly `dependency: "alloy-primitives"`, zero first-party credit)
- **Target**: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0`, `#![forbid(unsafe_code)]`, `bytes = "=1.11.1"`, `tikv-jemallocator = "=0.6.0"`, deterministic double-build.
- **Execution boundary**: Static ELF comparison and clean-room Rust compilation only. No captured binary executed. Zero byte transplantation.
- **Gate status**: Reconstructs **15** previously unmatched, strictly non-overlapping `alloy_primitives::LogData` (`{ topics: Vec<B256>, data: Bytes }`, `57 B` each = **+855 B**, `0` non-relocation diffs) CGU copies and places all **15/15** `_rjem_sdallocx@got` (`0x64df4a0`) relocations from non-`evm` `orderbook` witness `node115-fp-serde-23bc530` to **855/855 B (100.00% raw-equal)**.

## Reproduce & Verify

```bash
(cd research/work-items/RE-011-i3918-evm-logdata-drops-raw-equal-115 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-011-i3918-evm-logdata-drops-raw-equal-115/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_evm_i3918_logdata_drops_raw_equal_115.py
```
