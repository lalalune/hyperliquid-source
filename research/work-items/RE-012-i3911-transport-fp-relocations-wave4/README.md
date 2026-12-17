# RE-012-i3911-transport-fp-relocations-wave4

- **Target:** Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes)
- **Component / Issue:** `transport` (`#3911`)
- **Scope:** Zero-peeking relocation closure for **14** remaining uncovered relocation-qualified first-party `transport` byte-windows (`2,718 B`), strictly disjoint from `RE-012-i3911-transport-fp-relocations`, `RE-012-i3911-transport-fp-relocations-wave3`, `RE-012-i3911-transport-bound-relocations`, and `RE-012-i3911-transport-fp-bound-relocations`.

## Zero-Peeking Oracles

- **Crate-band `.data.rel.ro` `&["Ip"]` + held-out non-`transport` 7-reloc RMP enum `visit_bytes` witnesses:** All 6 `NodeIp` RMP field visitors (`26745e0`, `2674690`, `41fd080`, `41fd130`, `59fc2a0`, `59fc350` -> `6/6` 100.00% raw-equal, `24/24` relocs).
- **Held-out `risk` `OraclePxs::serialize` + `.data.rel.ro` `"Ip"` + held-out `foundation` `IpAddr::serialize` (`0x25bd680`):** All 3 `NodeIp::serialize` windows (`26a7660` 100.00% raw-equal `4/4`, `422fe40` `3/4`, `5a2fa70` `3/4`).
- **Held-out `serialization`/`foundation` registered helpers + blind `.rodata` 6-arm jump-table + unique 1-hit `.rodata` strings + held-out `node-runtime` punctuation / `.got`:** `w7` (`2e464f0` `8/10`, `5aac6a0` `4/5`), `w8` (`2b40880` `3/10`), `ser2` (`53caf10` `6/9`), and `ser3` (`4771750` `6/9`).

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -O research/work-items/RE-012-i3911-transport-fp-relocations-wave4/rebuild.py --check --stage-check
PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_transport_i3911_fp_relocations_wave4_115.py
```
