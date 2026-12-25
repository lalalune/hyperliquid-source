# RE-012-node115-agy-infoapi-batch3

Independent safe Rust (`#![forbid(unsafe_code)]`, `rustc 1.95.0`, ThinLTO, zero crates.io registry dependencies) clean-room reconstruction of 2 complete first-party `info-api` `.eh_frame` FDEs in Linux x86-64 node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

| Address | Extent | Bytes | Raw Equal | Fixed Equal | Relocations | CFI / LSDA | Role |
|---|---:|---:|---:|---:|---:|---|---|
| `0x2a4ea20` | `0x2a4ea20..0x2a4f576` | 2902 | 2686/2902 | 100% (0 non-reloc diffs) | 55 | 61B / 112B | profiled read closure: perpDexAssets by DEX name (0x2eed380) |
| `0x2a47db0` | `0x2a47db0..0x2a4854b` | 1947 | 1752/1947 | 100% (0 non-reloc diffs) | 49 | 61B / 108B | profiled read closure: user query returning 0x38-byte owned reply (0x2f0eeb0) |

Total: **2 complete FDEs, 4849 bytes** (4438/4849 raw-equal, 0 non-relocation diffs outside 104 bound ELF relocations; equal CFI unwind programs and byte-identical LSDA exception tables).

## Verification

```bash
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-012-node115-agy-infoapi-batch3/verify.py --rebuild --controls
(cd research/work-items/RE-012-node115-agy-infoapi-batch3 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_infoapi_batch3_115 -v
python3 -B tools/byte_window_overlaps.py
```
