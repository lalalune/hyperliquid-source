# RE-002 · Peer-relocation placements across unmined-crates wave19 & zforks wave4

Issue #3929 (Node #115 acceptance audit — cross-component vendored-dependency relocation closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Applying the held-out peer-template relocation algorithm
([RE-002-node115-sysroot-peer-relocations](../RE-002-node115-sysroot-peer-relocations/README.md),
algorithm SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`) plus
unwind-matched local-call carry-over (`< 4096` bytes, identical FDE length) strictly to
active `dependency == "vendored-crates"` windows across `RE-002-i3929-tokio-rayon-vtable-census`,
`RE-002-node115-unmined-crates-wave19-census`, and `RE-002-node115-zforks-wave4-byte-matches`:

| Source RE-002 census | Attempted | Upgraded (`registered`) | Newly 100% raw-equal (`full`) | Bytes in 100% raw-equal FDEs | Raw-equal byte gain |
| --- | ---: | ---: | ---: | ---: | ---: |
| [unmined-crates-wave19](../RE-002-node115-unmined-crates-wave19-census/) | 8 | 6 | 0 | 0 | +55 |
| [zforks-wave4-byte-matches](../RE-002-node115-zforks-wave4-byte-matches/) | 2 | 2 | 1 | 218 | +36 |
| **Total** | **10** | **8** | **1** | **218** | **+91** |

- **Relocations placed:** 24 exact 4-byte fields (`5 PLT32`, `19 GOTPCREL`) out of 37 proposed (`6 PC32`, `12 PLT32`, `19 GOTPCREL`).
- **Unmasked byte equality:** rises from `1,050 / 1,186` to `1,141 / 1,186` (+91 bytes; 13 remaining relocation fields).
- **Complete 100% raw-equal FDEs:** 1 complete `.text` FDE (218 bytes) with `relocations: null`.
- **Negative & corruption controls:**
  - All `24 / 24` +8-byte destination shifts fail (`shifted_fields = 24`, `shifted_changed_bytes = 25`).
  - All `8 / 8` single-bit placed-field corruption controls fail `tools/byte_progress.compare`.
  - All 9 rejected/partial full-trial bodies are preserved in `rejected.bin`; rejected fields revert to compiler zeroes in `placed.bin`.
- **Attribution & gates:** Strictly `dependency: "vendored-crates"` (zero sysroot windows, zero first-party credit, zero new coverage extent, zero gate flips). Original unlinked entries are preserved inline under `prior_candidate`. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-tokio-rayon-peer-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/rebuild.py"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_tokio_rayon_peer_relocations_115.py
```

Raw replay output is recorded in [offline.log](offline.log).
