# RE-009 node #115: `storage` data closure wave 3 (14 `.rodata` items, 223 B)

- **Component:** `storage` (issue #3910).
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `-Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 -Clto=thin`. Zero Cargo, zero `registry+` crates.io dependencies.
- **Claim:** registers 14 newly covered first-party `.rodata` data windows (`223 B`) in `research/data-windows/agy-storage-data-wave3.json`, closing **15** previously uncovered `.rodata` references across `storage` functions (`189/241 -> 204/241`). No code window or gate changes.

## Result

All 14 items are extracted from two clean, zero-Cargo `rustc +1.95.0` builds whose matched functions equal `#115` outside relocation fields (`RE-009-i3910-storage-dec24-shell-files` and `RE-009-i3910-storage-dec24-checked-block`), and match `#115` `.rodata` **223 / 223 bytes (100.00%)**:

| Address | Size | Harness | Referenced by | Description |
| --- | ---: | --- | --- | --- |
| `0x4345c9` | 34 B | `shell-files` | `0x1535fd0+0x544` | `Shell::wait_inner` error format template |
| `0x438840` | 25 B | `shell-files` | `0x15028f0+0x217` | `copy_dir_with_options` format template |
| `0x43cad9` | 16 B | `shell-files` | `0x1535fd0+0x4a6` | `Shell::wait_inner` `invalid cmd:` template |
| `0x446bb2` | 16 B | `shell-files` | `0x1535fd0+0x42` | `Shell::wait_inner` `shell_rs_out/` template |
| `0x44b7f0` | 31 B | `shell-files` | `0x15024a0+0x49` | `write_bytes_to_file` temp-path template |
| `0x44e478` | 23 B | `shell-files` | `0x1535fd0+0x1c3` | `Shell::wait_inner` `/dev/null` redirect template |
| `0x457c40` | 32 B | `checked-block` | `0x41d5d90+0x156` | `EMPTY_ROOT_HASH` `.rodata.cst32` (covers `0x457c40` and `0x457c50`) |
| `0x45a0f0` | 4 B | `shell-files` | `0x1535fd0+0x106` | `2>&1` `.rodata.cst4` |
| `0x465a05` | 2 B | `shell-files` | `0x15028f0+0x107` | `-R` |
| `0x465a07` | 3 B | `shell-files` | `0x15028f0+0x100` | `-al` |
| `0x465a0a` | 2 B | `shell-files` | `0x15028f0+0x118` | `cp` |
| `0x466ac0` | 26 B | `shell-files` | `0x1535fd0+0x17a` | `Shell::wait_inner` output-file redirect template |
| `0x466ada` | 2 B | `shell-files` | `0x1535fd0+0x224` | `-c` |
| `0x466adc` | 7 B | `shell-files` | `0x1535fd0+0x24f` | `/bin/sh` |

## Reproduce

```sh
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-009-node115-agy-storage-data-wave3/verify.py --rebuild --check
(cd research/work-items/RE-009-node115-agy-storage-data-wave3 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_storage_data_wave3_115 -v
```
