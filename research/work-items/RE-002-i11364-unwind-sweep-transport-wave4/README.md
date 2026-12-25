# RE-002-i11364-unwind-sweep-transport-wave4

Transport unwind sweep, Wave 4 (Linux x86-64 **hl-node #115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, Refs `#3911`, `#11364`).

## Scope & Results

Built **9 / 9** remaining owning first-party `transport` harnesses offline with
`rustc 1.95.0 (59807616e 2026-04-14)` (`0` failures):

1. `RE-006-i3911-transport-dec24-forward-loop` (`0x5a35480` `2,760 B` — `equal`)
2. `RE-012-node115-async-greeting#cgu1` (`0x2b7a0b0`, `0x2ced620`, `0x5ab25f0`, `0x5ab5b50` — `4x equal`)
3. `RE-012-node115-lz4-timing` -> `RE-012-node115-rw-observers` (`0x47721f0` — `equal`) & `RE-012-node115-lz4-timing/sampler-placement` (`0x47855c0` — `padding`)
4. `RE-012-i3911-a-pool` (`0x154f790`, `0x4770830` — `2x equal`)
5. `RE-012-i3911-a-delay` (`0x4774080`, `0x47742b0`, `0x47744e0` — `3x equal`)
6. `RE-012-i3911-channel-error` (`0x4775560` — `equal`)
7. `RE-012-node115-transport-greeting-decode/placed-decoder` (`0x2ce1590` — `equal`)

| Category | Windows | FDE bytes | LSDA bytes | Total |
| --- | ---: | ---: | ---: | ---: |
| `open.equal` | `13` | `812` | `523` | `1,335 B` |
| `open.padding` | `1` | `76` | `61` | `137 B` |
| **Total** | **`14`** | **`888`** | **`584`** | **`1,472 B`** |

First-party `transport` (`244` windows) unwind coverage rises from
**`203 / 244` (`83.2%`, `196` equal + `7` padding, `41` open)** to
**`217 / 244` (`88.9%`, `209` equal + `8` padding, `27` open)**.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-transport-wave4/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_unwind_sweep_transport_wave4_3911_115.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O tools/unwind_registry.py --summary
```

All `6 / 6` negative controls (`equal record digest altered`, `equal window relabelled padding`,
`prior already equal`, `one equal window dropped`, `duplicate window row`,
`differing window claimed equal`) are rejected.
