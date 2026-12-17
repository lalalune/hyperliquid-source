# RE-012 | Node #115 `transport` Outlined Encode & Diagnostic Twin Batch (Issue #3911)

- **Component:** `transport` (`net_utils/src/tcp/write.rs`, `read.rs`, `ip-config-reader`, `rateconfig`, `async-greeting`)
- **Target release (exclusive):** Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Static verification only:** Captured binary is never executed. Zero new external `Cargo.lock` or `crates.io` dependencies.

## Verified First-Party FDEs (`21` FDEs, `+4,804 B`, `3,900/3,900` Unmasked Bytes Equal, `0` Extent Mismatches)

1. **`tcp_write_encode_383` (`8 x 383 B = 3,064 B`):** `0x5860f30`, `0x5861230`, `0x58613b0`, `0x5861530`, `0x58616b0`, `0x5861830`, `0x5861b30`, `0x5861cb0` — contiguous `net_utils/src/tcp/write.rs` outlined encode wrapper monomorphizations flanking registered `0x58610b0` and `0x58619b0` (`311/311` unmasked bytes equal to `RE-012-node115-transport-rejection-encode/rebuilt.hex`, `18` relocations each; every single wrapper calls a verified `534 B` `foundation-blocking` two-pass encoder `0x4e452c0..0x4e49da0`).
2. **`frame_read_diag_120` (`10 x 120 B = 1,200 B`):** `0x5829720`, `0x58297a0`, `0x58298a0`, `0x58299a0`, `0x5829a20`, `0x5829b20`, `0x5829c20`, `0x582a020`, `0x582a0a0`, `0x582a2a0` — `LimitedDebug` 10,000-byte diagnostic formatters surrounding registered `node115-fp-frame-read-582a1a0` (`100/100` unmasked bytes equal to `RE-012-node115-frame-read/rebuilt.hex`, `5` relocations each).
3. **`ip_config_reader_198` (`198 B`):** `0x4773ef0..0x4773fb6` (bracketed in `transport` mapped inventory, `150/150` unmasked bytes equal to `RE-012-node115-ip-config-reader/rebuilt.hex`, `12` relocations).
4. **`rateconfig_198` (`198 B`):** `0x50df4c0..0x50df586` (`150/150` unmasked bytes equal to `RE-012-node115-ip-config-file/rebuilt.hex`, `12` relocations).
5. **`async_greeting_144` (`144 B`):** `0x2ced620..0x2ced6b0` (adjacent to `node115-fp-channels-2ced6b0`, `112/112` unmasked bytes equal to `RE-012-node115-async-greeting/rebuilt.hex`, `8` relocations).

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-node115-transport-encode-and-diag-twins/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_transport_encode_and_diag_twins_115 -v
```
