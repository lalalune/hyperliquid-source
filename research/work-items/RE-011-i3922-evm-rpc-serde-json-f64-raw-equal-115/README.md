# RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` compiled-byte reconstruction of **7 previously unmatched Node `#115` `serde_json::serialize_f64` (`230 B` × 7 = `+1,610 B` -> `1,610 / 1,610 B = 100.00%` raw-equal)** FDEs against `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

- **Strict dependency attribution:** Every record is explicitly tagged `"dependency": "serde_json"` (`"component": "evm-rpc"`), with zero first-party credit claimed.
- **Zero-peeking relocation basis (28/28 placed, 0 remaining):**
  - `zmij::Buffer::format_finite@got` (`0x64e13d0`): unique ELF `.rela.dyn` entry for registered `node115-w3-thinlto-vendored-crates-5d0e4c0`.
  - `memcpy@got` (`0x64df508`): ELF `.rela.dyn` + `.dynsym` + `.dynstr` `GLOB_DAT` entry for `memcpy`.
  - `RawVecInner::do_reserve_and_handle` (×2 per window): registered `foundation` `node115-coll-w12-*` windows (`16e0cd0`, `231e050`, `43bd910`, `4787e90`, `5963a10`).
- **Targets (zero overlap with `research/byte-windows`):** `0x1703950`, `0x2762880`, `0x2774670`, `0x36a4070`, `0x4774eb0`, `0x5495080`, `0x56187a0`.
