# RE-012: Node #115 `transport` First-Party Relocation Placement (Wave 3)

- **Component ID**: `transport` (Issue #3911 — Network utilities, gossip, and TCP framing)
- **Target release / artifact**: Linux x86-64 node #115, `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Claim status**:
  - **Observation**: Strictly zero-peeking relocation placement across the 12 uncovered same-extent first-party `transport` windows (`5,041 B`, `172` relocations) from `wave7-consolidation`, `wave8-consolidation`, `serialize-wave3-census`, and `ws-thinlto-wave1-census` upgrades **10/12 windows (`4,745 B`)**, placing **90/90** proposed 4-byte PC-relative displacements (`0` rejected, **+337** raw-equal bytes; staged `transport` raw-equal `19,615 -> 19,952 B`).
  - **Inference**: Oracle destinations are derived solely from pure ELF `.dynsym`/`.rela.dyn`/`.got` inversions, unique `.rodata` literals and Rust 1.95.0 packed `core::fmt::Arguments` templates (`count == 1`), blind `.rodata` jump-table scanning against unlinked Capstone instruction boundaries, and strictly held-out non-`transport` (`component != "transport"`) witnesses.
  - **Unresolved**: Remaining unplaced relocations in the 10 partially-placed upgraded windows (multi-copy `.rodata` strings such as `"rate limited"`, `"NoClientBlocks"`, `"start_round"`, `"end_round"`, `"TcpGreeting"`, CGU-local vtables/overflow locations, and field-type-specific callees), plus the 2 untouched `NodeIp::serialize` windows (`0x422fe40`, `0x5a2fa70`, `296 B`) and full-scope `transport` `identity` gate closure (`identity` remains `false`).
- **Scope included**: Independent zero-peeking relocation placement, exact reversibility proofs, `+8`-byte shift and 1-bit flip negative controls, and staged `byte_progress.load_coverage` verification for all 12 eligible windows.
- **Scope excluded**: Full `transport` `identity` gate; any reading of target `transport` `.text` displacements during oracle construction; execution of captured binaries.

## Reproduce

- **Working directory**: repository root
- **Platform**: Linux x86-64
- **Toolchain**: Python 3 (`tools/byte_progress.py`, `tools/elf_index.py`, `capstone`), offline read-only access to `artifacts/node/115/hl-node`
- **Side effects**: Read-only on committed artifacts; `--stage-check` writes and deletes a temporary JSON file under ignored `work/i3911/`.

```bash
(cd research/work-items/RE-012-i3911-transport-fp-relocations-wave3 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-012-i3911-transport-fp-relocations-wave3/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_transport_i3911_fp_relocations_wave3_115.py
```

## Evidence

- **Coordinate system**: ELF virtual addresses in `.text`, `.rodata`, `.data.rel.ro`, `.got`, `.dynsym`, and `.rela.dyn`.
- **Phase 1–2 zero-peeking oracles** (frozen strictly before reading target `transport` `.text`):
  1. Pure ELF `.dynsym` (`memcpy` `GLOB_DAT`) and `.rela.dyn` `.got` inversions from matched `component != "transport"` windows (`DebugStruct::field`, `core::fmt::write`, `serde_json::error::Error::syntax`, `core::panicking::panic`, `core::num::overflow_panic::add`, `panic_const_sub_overflow`).
  2. Blind unique `.rodata` literals and Rust 1.95.0 packed `core::fmt::Arguments` templates (`count == 1` across `.rodata`), including exact `#115` `ClientBlocksError::Display` templates `"invalid client block range: {}-{}"` (`0x430d15`), `"client block round too small: {} <= {}"` (`0x436d5d`), and `"client block round too large: {} > {}"` (`0x43d2ae`).
  3. Blind 4-byte-aligned `.rodata` PC-relative jump-table scans validated strictly against unlinked Capstone instruction boundaries (`0x938ee8` for `0x5a2d540`, `0x939ed4` for `0x5aaa0c0`).
  4. Strictly held-out non-`transport` witnesses: `node-runtime` `Debug`/`Display` formatting constants (`" }"`, `"}"`, `"("`, `"(\n"`, `",\n"`, `")"`, `PadAdapter` `.data.rel.ro` vtable, `<Round as Display>::fmt`) and `serialize-wave3-census` crate-banded peers (`band_28`, `band_42`, `band_53` for `RawVec::do_reserve_and_handle`, 40-byte panic message, panic `Location`, `compound_end`, and `first_key_call`).
- **Committed raw artifacts**: [`placed.bin`](placed.bin) (`4,745` bytes, SHA-256 `bad40353f024a54ff4f837554f5fab303f55ae5cd5f7343a2b959a0df8e81f6d`), [`rejected.bin`](rejected.bin) (`0` bytes, SHA-256 `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`), [`comparison.json`](comparison.json), [`rebuild.py`](rebuild.py), and [`MANIFEST.sha256`](MANIFEST.sha256).

## Implementation and comparison

- **Comparison rule**: Every upgraded window starts from its archived `rustc +1.95.0` clean-room object bytes in `research/byte-windows.json` (`prior_source_body_sha256`), encodes only the 4-byte little-endian PC-relative displacement for accepted oracle slots, and verifies `byte_progress.compare` under surviving relocations.
- **Negative & corruption controls**:
  - **Reversibility (10/10)**: Zeroing all placed 4-byte fields recovers the exact `prior_source_body_sha256` of every upgraded window.
  - **+8-byte shift control (90/90)**: Shifting every placed destination VA by `+8` bytes fails against target `.text` bytes.
  - **1-bit corruption control (10/10)**: Flipping bit 0 of the first placed displacement fails `byte_progress.compare` (`relocation_qualified == False`).

## Results and limitations

| Window | Role | Bytes | Placed / Total Relocs | Raw Gain |
| --- | --- | ---: | ---: | ---: |
| `0x5a2d540` | `<&ClientBlocksError as Debug>::fmt` | 584 | 14 / 24 | +53 B |
| `0x5a2e730` | `<&GossipRpcResponse as Debug>::fmt` | 739 | 12 / 20 | +44 B |
| `0x5aaa0c0` | `<ClientBlocksError as Display>::fmt` | 394 | 13 / 14 | +48 B |
| `0x2c7ca40` | `<&TcpGreeting as Debug>::fmt` (CGU 2) | 253 | 3 / 10 | +12 B |
| `0x2cd3e80` | `<TcpGreeting as Debug>::fmt` (CGU 3) | 253 | 3 / 10 | +12 B |
| `0x57d12a0` | `<&TcpGreeting as Debug>::fmt` (CGU 4) | 253 | 3 / 10 | +11 B |
| `0x5aa85a0` | `<TcpGreeting as Debug>::fmt` (CGU 5) | 253 | 3 / 10 | +11 B |
| `0x28b4700` | `GossipPriorityGasAuction::serialize` (`band_28`) | 672 | 13 / 22 | +52 B |
| `0x420faf0` | `GossipPriorityGasAuction::serialize` (`band_42`) | 672 | 13 / 22 | +47 B |
| `0x537ca60` | `GossipPriorityGasAuction::serialize` (`band_53`) | 672 | 13 / 22 | +47 B |
| `0x422fe40`, `0x5a2fa70` | `NodeIp::serialize` (×2, untouched) | 296 | 0 / 8 | 0 B |
| **Total** | **10 / 12 upgraded (`4,745 / 5,041 B`)** | **5,041** | **90 / 172 (0 rejected)** | **+337 B** |

- **Gate request**: None (`identity` remains `false`; remaining relocations and registered extent mismatches remain tracked separately).
