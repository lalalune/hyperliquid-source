# RE-012-i3911-transport-fp-relocations

Issue: `#3911` (`Node #115 acceptance: Network transport (transport)`)
Component: `transport` (first-party `net_utils` / `node115-*` aligned windows)
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes, Linux x86-64 ELF64)

## Scope and Objective

This work item performs zero-peeking, independent relocation placement across **34 existing aligned first-party `transport` `.text` FDE windows (`6,183 B`, `181` relocations)**, upgrading all 34 windows to **100% raw byte equality (`relocations: null`)** against `hl-node #115`.

No new coverage extent is claimed (`0` new windows, `0` dependency drift, `0` gate flips). Every upgraded window preserves its exact unlinked clean-room rebuild entry in `prior_candidate` (and in `previous.json`), and every placed byte sequence is strictly reversible back to its exact `prior_source_sha256` by restoring the 4-byte relocation slots.

### Families Covered (34 First-Party Windows, 6,183 B, 181 Relocations)

1. **20 `Visitor::expecting` FDEs (`20 x 25 B = 500 B`, `20` relocations)**
   - Resolved via unique 1-hit `.rodata` string singletons (excluding `" with "` Serde error suffixes):
     - `node115-fp-debug-w1-3f99320` (`0x3f99320..0x3f99339`), `node115-fp-debug-w1-3fb0490` (`0x3fb0490..0x3fb04a9`), `node115-fp-debug-w1-4526ec0` (`0x4526ec0..0x4526ed9`), `node115-fp-debug-w1-47d64d0` (`0x47d64d0..0x47d64e9`), `node115-fp-debug-w1-4d4ff40` (`0x4d4ff40..0x4d4ff59`), `node115-fp-debug-w1-56515a0` (`0x56515a0..0x56515b9`), `node115-fp-debug-w1-59842e0` (`0x59842e0..0x59842f9`), `node115-fp-debug-w1-5985200` (`0x5985200..0x5985219`), `node115-fp-debug-w1-5ab38a0` (`0x5ab38a0..0x5ab38b9`), `node115-fp-serde-w4-28bd420` (`0x28bd420..0x28bd439`), `node115-fp-serde-w4-2f51430` (`0x2f51430..0x2f51449`), `node115-fp-serde-w4-30e54f0` (`0x30e54f0..0x30e5509`), `node115-fp-serde-w4-322c4a0` (`0x322c4a0..0x322c4b9`), `node115-fp-serde-w4-35aa240` (`0x35aa240..0x35aa259`), `node115-fp-serde-w4-40f9260` (`0x40f9260..0x40f9279`), `node115-fp-serde-w4-4666920` (`0x4666920..0x4666939`), `node115-fp-serde-w4-4781f90` (`0x4781f90..0x4781fa9`), `node115-fp-serde-w4-4e3f440` (`0x4e3f440..0x4e3f459`), `node115-fp-serde-w4-500f460` (`0x500f460..0x500f479`), `node115-fp-serde-w4-5801e50` (`0x5801e50..0x5801e69`).
2. **14 core `net_utils` transport FDEs (`5,683 B`, `161` relocations)**
   - `node115-fp-net-utils-4784d00` (`0x4784d00..0x4784e1b`, `283 B`, `5` relocs) — `Stream::new`
   - `node115-fp-net-utils-4784e20` (`0x4784e20..0x4784f53`, `307 B`, `8` relocs) — `Stream::peer_addr`
   - `node115-fp-traffic-47812c0` (`0x47812c0..0x478151f`, `607 B`, `15` relocs) — `Traffic::megabytes_per_second`
   - `node115-fp-rate-limit-59db700` (`0x59db700..0x59db985`, `645 B`, `16` relocs) — `RateLimiter` reset (variant A)
   - `node115-fp-rate-limit-59db990` (`0x59db990..0x59dbc15`, `645 B`, `16` relocs) — `RateLimiter` reset (variant B)
   - `node115-fp-ip-476c260` (`0x476c260..0x476c477`, `535 B`, `10` relocs) — `IpSemaphore::prune`
   - `node115-fp-ip-4770f40` (`0x4770f40..0x47710d9`, `409 B`, `12` relocs) — `IpSemaphore::acquire`
   - `node115-fp-async-greeting-2b7a0b0` (`0x2b7a0b0..0x2b7a139`, `137 B`, `7` relocs) — TCP greeting decode error (`0x2b7*` CGU)
   - `node115-fp-async-greeting-5ab25f0` (`0x5ab25f0..0x5ab267f`, `143 B`, `7` relocs) — TCP greeting decode error (`0x5ab*` CGU)
   - `node115-fp-chunk-write-5ab6ce0` (`0x5ab6ce0..0x5ab6def`, `271 B`, `11` relocs) — TCP automatic write policy
   - `node115-fp-greeting-write-2b7a140` (`0x2b7a140..0x2b7a28c`, `332 B`, `14` relocs) — TCP ABCI greeting send poll
   - `node115-fp-async-greeting-2b79e30` (`0x2b79e30..0x2b7a0a5`, `629 B`, `20` relocs) — TCP greeting read poll
   - `node115-fp-tcp-5ab3a50` (`0x5ab3a50..0x5ab3b8a`, `314 B`, `14` relocs) — `Stream::read_exact`
   - `node115-fp-tcp-2b780d0` (`0x2b780d0..0x2b782d5`, `517 B`, `20` relocs) — `Stream::read_header`

## Independent Zero-Peeking Placement Sources

`rebuild.py` computes every 32-bit PC-relative displacement solely from ELF metadata and independent witnesses without reading target `.text` bytes for the 34 windows under test:
- Unique matched FDE start addresses from `research/byte-windows.json`
- `.rela.plt` / `.plt` dynamic symbols (`_Unwind_Resume`, `malloc`, `free`, `realloc`, `clock_gettime`, `memcpy`)
- `.rela.dyn` `R_X86_64_GLOB_DAT` symbols and `R_X86_64_RELATIVE` GOT slots for matched FDEs
- Independent `parking_lot::RawMutex::lock_slow` GOT witness outside this batch (`0x4772163` in `0x4771f70`, passing `0x3b9aca00`)
- Unique `.rodata` string singletons and `.rodata.cst8` IEEE-754 `f64` constants (`1_000_000.0`, `1e-9`)
- `.data.rel.ro` `core::panic::Location` records indexed by `(file, line, col)` and CGU ordering (`min`/`max`, and paired `tokio::io::read_buf.rs:182:9` preceding `net_utils/src/tcp/tcp_stream.rs:45:80` within `0x400` B)
- Blind `.rodata` 4-cell and 8-cell relative jump-table scans matching each FDE's own `[start, end)` extent

## Measured Results and Negative Controls

- **Windows upgraded**: `34 / 34` (`100%` raw-equal, `relocations: null`)
- **Bytes covered**: `6,183 B` (`5,513 B` raw-equal before -> `6,183 B` raw-equal after, `+670` raw-equal B)
- **Relocations placed**: `181 / 181` (`0` remaining relocations)
- **Negative controls**:
  - `34 / 34` exact reversibility back to `prior_source_sha256`
  - `181 / 181` `+8` byte displacement shifts rejected
  - `6 / 6` `+4` byte jump-table shifts rejected
  - `34 / 34` byte-0 1-bit flips rejected

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3911-transport-fp-relocations/rebuild.py --check
(cd research/work-items/RE-012-i3911-transport-fp-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_transport_i3911_transport_fp_relocations_115.py
```

Tooling: Python `3.14`, target `hl-node #115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
