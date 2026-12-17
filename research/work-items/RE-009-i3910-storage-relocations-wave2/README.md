# RE-009-i3910-storage-relocations-wave2

Independent zero-peeking relocation placement (Wave 2) for 22 first-party
`storage` (`#3910`) windows in Linux x86-64 Node `#115`
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Result

- **Disjoint from Wave 1** (`RE-009-i3910-storage-relocations-raw-equal`, 29 windows / 6,858 B).
- **22/22 windows upgraded to 100.00% raw-equal (`7,704 / 7,704 B`)**, placing all
  **277/277** x86-64 `PC32` relocations with **0 mismatches** and **0 surviving open relocations**.
- Combined with the 3 baseline raw-equal windows (`749 B`) and Wave 1 (`29` windows / `6,858 B`),
  **54 / 69** (`78.3%`, `15,311 B`) of registered first-party `storage` windows in
  `research/byte-windows.json` now have independent 100% raw-equal placements.

## Window Groups Covered (22 Windows, 7,704 B, 277 Relocations)

| Group | Windows | Bytes | Relocs |
|---|---:|---:|---:|
| `IndexedArtifactContentSerde` JSON `visit_str` (`0x1500470`, `0x57c41a0`) | 2 | 586 | 10 |
| EVM `DbHub` fast/slow dir (`0x16928b0`, `0x16929b0`) | 2 | 508 | 22 |
| Checkpoint home dir & `Display` (`0x1692ab0`, `0x1692bf0`, `0x59ff960`, `0x5a2edc0`, `0x44dbed0`) | 5 | 582 | 27 |
| RocksDB checkpoint stats & shard marker (`0x1692ff0`, `0x1696b90`) | 2 | 963 | 39 |
| `DbHome` EVM & Exchange/RPC bundle guards (`0x44699c0`, `0x5a007c0`) | 2 | 1,361 | 63 |
| Path-exists checks (`0x1500a60`, `0x1500d20`) | 2 | 582 | 26 |
| Block table key, dynamic prefix & archive index (`0x26990d0`, `0x2697f20`, `0x232e7d0`) | 3 | 1,002 | 31 |
| EVM checkpoint hash batches (`0x3c29090`, `0x3c29210`, `0x3c29370`) | 3 | 1,047 | 34 |
| Current EVM snapshot hash (`0x38c2e00`) | 1 | 1,073 | 25 |
| **Total** | **22** | **7,704** | **277** |

## Zero-Peeking Resolution Discipline

`rebuild.py` never reads displacement bytes from any of the 22 target `storage` windows when
resolving relocation targets:

1. **`.text`**: looked up by registered window ID in `research/byte-windows.json`.
2. **`.plt`**: `_Unwind_Resume@plt` resolved from `.rela.plt` + `.dynsym`/`.dynstr` and `.plt` `ff 25` stub match.
3. **`.got`**: `memcpy` via `.rela.dyn` `R_X86_64_GLOB_DAT`; 19 slots via `.rela.dyn` `R_X86_64_RELATIVE` addend matching a registered window start; `GLOBAL_CHAIN` slot cross-checked across 2 external non-storage windows (`node115-fp-foundation-restart-1562300` + `node115-constants-scheduled-factor-15474d0`) and verified to target `.data`.
4. **`.data`**: `OnceLock` static cross-checked across 2 external non-storage windows (`node115-fp-w5-abci-27604d0` + `node115-fp-rateconfig-57d32a0`) and verified against `.rela.dyn` (`R_X86_64_RELATIVE -> .text`) and `OnceState::Incomplete` (`+0x18 == 3`).
5. **`.rodata`**: 22 unique (`count == 1`) byte signatures plus exact 12-entry relative jump-table scans for `0x1500470` and `0x57c41a0`.
6. **`.data.rel.ro`**: trait vtables matched via `.rela.dyn` method pointers (`count == 1`), vtable-adjacent `core::panic::Location` records verified against file/line/col, unique/CGU-ordered `Location` and `&[&str]` slice records, and the 3-element `RocksDbShard` name pointer table.

## Reproduction & Verification

```bash
python3 research/work-items/RE-009-i3910-storage-relocations-wave2/rebuild.py --verify
python3 -O -m unittest -v tests/test_storage_i3910_relocations_wave2_115.py
python3 tools/verify_packets.py
```

## Remaining Scope

- **15 first-party `storage` windows (`9,264 B`)** remain relocation-qualified but not yet raw-equal because they call unregistered `.text` helpers (`0x1505a50`, `0x1561530`, `0x1695cd0`, `0x1696120`, `0x1696780`, `0x1698d10`, `0x1968f20`, `0x24a7830`, `0x38b3ad0`, `0x422f030`, `0x422f320`, `0x4468e30`, `0x46dcf90`, `0x56161a0`, `0x57c58d0`, `0x57c6110`, `0x5b0a510`, `0x5b0d4b0`, `0x5b27940`).
- This packet does not mutate `research/byte-windows.json` or claim full-scope `storage` `identity` closure.
