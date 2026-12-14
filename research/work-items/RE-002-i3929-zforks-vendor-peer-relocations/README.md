# RE-002 · Peer-relocation placements across seven zforks/vendor/rmp-serde RE-002 censuses

Issue #3929 (Node #115 acceptance audit — cross-component vendored-dependency relocation closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Applying the held-out peer-template relocation algorithm
([RE-002-node115-sysroot-peer-relocations](../RE-002-node115-sysroot-peer-relocations/README.md),
algorithm SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`) plus
unwind-matched local-call carry-over (`< 4096` bytes, identical FDE length) strictly to
active `dependency == "vendored-crates"` windows across eight unplaced RE-002 censuses
(seven with peer copies; strictly non-overlapping with sysroot work and Batch 1):

| Source RE-002 census | Attempted | Upgraded (`registered`) | Newly 100% raw-equal (`full`) | Bytes in 100% raw-equal FDEs | Raw-equal byte gain |
| --- | ---: | ---: | ---: | ---: | ---: |
| [rmp-serde-std-visitors](../RE-002-node115-rmp-serde-std-visitors-census/) | 214 | 210 | 3 | 1,163 | +3,034 |
| [zforks-thinlto-byte-matches](../RE-002-node115-zforks-thinlto-byte-matches/) | 144 | 141 | 4 | 838 | +4,469 |
| [zforks-wave2-byte-matches](../RE-002-node115-zforks-wave2-byte-matches/) | 65 | 62 | 6 | 1,219 | +1,410 |
| [zforks-wave3-byte-matches](../RE-002-node115-zforks-wave3-byte-matches/) | 56 | 56 | 0 | 0 | +2,013 |
| [rust-vendor-wave5](../RE-002-node115-rust-vendor-wave5-census/) | 10 | 10 | 0 | 0 | +362 |
| [rust-vendor-wave6](../RE-002-node115-rust-vendor-wave6-census/) | 26 | 26 | 7 | 1,571 | +926 |
| [rust-vendor-wave7](../RE-002-node115-rust-vendor-wave7-census/) | 20 | 20 | 0 | 0 | +353 |
| **Total** | **535** | **525** | **20** | **4,791** | **+12,567** |

- **Relocations placed:** 3,224 exact 4-byte fields (`665 PC32`, `447 PLT32`, `2,112 GOTPCREL`) out of 5,270 proposed.
- **Unmasked byte equality:** rises from `184,591 / 204,692` to `197,158 / 204,692` (+12,567 bytes; 12,896 fewer relocation-masked bytes).
- **Complete 100% raw-equal FDEs:** 20 complete `.text` FDEs (4,791 bytes) with `relocations: null`.
- **Negative & corruption controls:**
  - All `3,224 / 3,224` +8-byte destination shifts fail (`shifted_fields = 3224`, `shifted_changed_bytes = 3322`).
  - All `525 / 525` single-bit placed-field corruption controls fail `tools/byte_progress.compare`.
  - All 515 rejected/partial full-trial bodies are preserved in `rejected.bin`; rejected fields revert to compiler zeroes in `placed.bin`.
- **Attribution & gates:** Strictly `dependency: "vendored-crates"` (zero sysroot windows, zero first-party credit, zero new coverage extent, zero gate flips). Original unlinked entries are preserved inline under `prior_candidate`. No captured binary was executed.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-zforks-vendor-peer-relocations
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_zforks_vendor_peer_relocations_115.py
```

Raw replay output is recorded in [offline.log](offline.log).
