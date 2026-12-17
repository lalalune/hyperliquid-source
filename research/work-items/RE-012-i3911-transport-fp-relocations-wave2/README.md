# RE-012-i3911-transport-fp-relocations-wave2

Issue: `#3911` (`Node #115 acceptance: Network transport (transport)`)
Component: `transport` (first-party `net_utils` / `gossip` / `node115-*` aligned windows)
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`105,896,032` bytes, Linux x86-64 ELF64)

## Scope and Objective

Strictly disjoint from Batch 2 (`RE-012-i3911-transport-fp-relocations`, 0 overlapping window IDs), this work item performs zero-peeking, independent relocation placement across **27 additional aligned first-party `transport` `.text` FDE windows (`9,834 B`)**, placing **312 / 323 relocations (`+1,163` raw-equal bytes)**:
- **20 windows upgraded to 100% raw byte equality (`relocations: null`, `5,617 B`)**:
  - `node115-fp-gossip-greeting-2c7bc50` (`0x2c7bc50`, `25 B`, `1/1`) — `TcpId::fmt`
  - `node115-fp-dbg-w2-transport-2674690`, `41fd130`, `59fc350` (`3 x 47 B`, `2/2` each) — `NodeIp::visit_str`
  - `node115-fp-gossip-greeting-2b415d0` (`0x2b415d0`, `51 B`, `2/2`) — `BroadcastGroup::fmt`
  - `node115-fp-lock-profiles-4770c30` (`0x4770c30`, `94 B`, `5/5`) — `Access::fmt`
  - `node115-fp-rateconfig-50dd4f0` (`0x50dd4f0`, `115 B`, `8/8`) — IP config read failure
  - `node115-fp-wst-w1-transport-26a7660` (`0x26a7660`, `148 B`, `4/4`) — `NodeIp::serialize` (CGU 0)
  - `node115-fp-dbg-w2-transport-26745e0`, `41fd080`, `59fc2a0` (`3 x 170 B`, `6/6` each) — `NodeIp::visit_bytes`
  - `node115-fp-rateconfig-50dd610` (`0x50dd610`, `198 B`, `12/12`) — IP config JSON failure
  - `node115-fp-w8-transport-2b40880` (`0x2b40880`, `253 B`, `10/10`) — `TcpGreeting::fmt` (CGU 0)
  - `node115-fp-w7-transport-5aac6a0` (`0x5aac6a0`, `279 B`, `5/5`) — `GossipRpcRequest::decode`
  - `node115-fp-ser2-transport-53caf10` (`0x53caf10`, `326 B`, `9/9`) — `BroadcasterBundle::serialize`
  - `node115-fp-ser3-transport-4771750` (`0x4771750`, `326 B`, `9/9`) — `ProfiledRwLockStats::serialize`
  - `node115-fp-w7-transport-2e464f0` (`0x2e464f0`, `439 B`, `10/10`) — `ClientBlocksError::decode`
  - `node115-fp-i3911-rwlock-record-delay-4771f70` (`0x4771f70`, `633 B`, `7/7`) — `rw_lock.rs` blocked-writer delay recorder
  - `node115-fp-tcp-4785a10` (`0x4785a10`, `1,021 B`, `37/37`) — `Compression::get`
  - `node115-fp-tcp-4781450` (`0x4781450`, `1,058 B`, `38/38`) — `Traffic::get`
- **7 windows partially upgraded (`4,217 B`, `131 / 142` relocations placed, `11` ambiguous/TLS/unmatched-callee sites honestly retained masked)**:
  - `node115-fp-tcp-client-5ab3b90` (`0x5ab3b90`, `2,038 B`, `73/74` placed; `1` ICF-merged `poll_evented.rs:302:26` Location retained masked)
  - `node115-fp-lock-profiles-4770c90` (`0x4770c90`, `675 B`, `14/16` placed; `1` `R_X86_64_GOTTPOFF` TLS offset + `1` multi-CGU `current.rs:41:53` Location retained masked)
  - `node115-fp-channels-2ced6b0` (`0x2ced6b0`, `613 B`, `24/26` placed; `2` `R_X86_64_GOTTPOFF` TLS offsets retained masked)
  - `node115-fp-frame-read-582a1a0` (`0x582a1a0`, `120 B`, `4/5` placed; `1` unmatched vtable retained masked)
  - `node115-fp-frame-read-2600090` (`0x2600090`, `120 B`, `4/5` placed; `1` unmatched vtable retained masked)
  - `node115-fp-greeting-write-58238a0` (`0x58238a0`, `322 B`, `6/8` placed; `2` unmatched bincode `Encode` callees retained masked)
  - `node115-fp-greeting-write-232b860` (`0x232b860`, `329 B`, `6/8` placed; `2` unmatched bincode `Encode` callees retained masked)

No new coverage extent is claimed (`0` new windows, `0` dependency drift, `0` gate flips). Every upgraded window preserves its exact unlinked clean-room rebuild entry in `prior_candidate` (and in `previous.json`), and every placed byte sequence is strictly reversible back to its exact `prior_source_sha256`.

## Independent Zero-Peeking Placement Sources

`rebuild.py` resolves every placed 32-bit PC-relative displacement without reading target `.text` bytes for any window in this batch:
- Matched FDE start addresses from `research/byte-windows.json`
- `.rela.plt` / `.plt` dynamic symbols (`_Unwind_Resume`) and `.rela.dyn` `R_X86_64_GLOB_DAT` (`close`, `getsockopt`, `__errno_location`, `memcpy`)
- Unique `.got` `R_X86_64_RELATIVE` slots for matched FDEs and `.data` `LazyLock`/`OnceLock` base offsets anchored by matched initializer FDEs (`node115-tcp-47834c0`, `node115-tcp-4780920`)
- Independent `parking_lot::RawMutex::lock_slow` GOT witness outside this batch (`0x4771093` in `0x4770f40`, passing `0x3b9aca00`)
- `.data.rel.ro` unique vtables (`drop=0`, exact `(size, align)`, matched method pointer), the exact 3 `(&"Ip", 2)` slices, and `core::panic::Location` records (unique, CGU `min`/`max`, or immediately preceding a unique vtable at `-0x18`)
- Unique `.rodata` string/struct/constant singletons and `.rodata.cst8` IEEE-754 `f64` constants (`2^64` = `u64::MAX as f64`, `(0.01, 0.05)`)
- Blind `.rodata` 7-cell, 8-cell, and 17-cell relative jump-table scans matching each FDE's own `[start, end)` extent

## Reproduction

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-012-i3911-transport-fp-relocations-wave2/rebuild.py --check
(cd research/work-items/RE-012-i3911-transport-fp-relocations-wave2 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_transport_i3911_transport_fp_relocations_wave2_115.py
```

Tooling: Python `3.14`, target `hl-node #115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
