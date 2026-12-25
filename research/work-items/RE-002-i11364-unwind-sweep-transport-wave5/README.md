# RE-002-i11364-unwind-sweep-transport-wave5

Transport unwind sweep, Wave 5 — **100.0% transport unwind closure** on Linux x86-64
**hl-node #115**, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (Refs `#3911`, `#11364`).

## Scope & Results

Rebuilt **23 / 23** owning `transport` harnesses offline with
`rustc 1.95.0 (59807616e 2026-04-14)` (`0` failures), closing every remaining
no-verdict `transport` window (`9` first-party + `17` dependency-tagged) and
upgrading the sole remaining first-party `padding` window (`0x4785a10`) to `equal`:

- **First-party `transport` (`9` newly closed + `1` upgraded -> `245 / 245 = 100.0%`, ALL `equal`):**
  `0x232b860`, `0x58238a0` (`two-pass`), `0x4785a10` (`getters`, `padding -> equal`),
  `0x2d4e520`, `0x476f4a0`, `0x476f710`, `0x476f920` (`report-lines#224d1a30`),
  `0x476fb90` (`timed-acquire#cgu3`), `0x477dea0` (`rate-buckets-tracker-load-477dea0`),
  `0x4784130` (`rate-buckets-new-4784130`).
- **Dependency-tagged `transport` (`17` newly closed -> `306 / 306 = 100.0%`):**
  `0x26aa030`, `0x26b0c40`, `0x2a03490`, `0x2ab0370`, `0x2ce0de0`, `0x4776de0`,
  `0x477c6b0`, `0x477cb30`, `0x477d970` (`padding`), `0x4782260` (`padding`),
  `0x4ef9b70`, `0x50edbc0`, `0x57d8f30`, `0x5954270`, `0x5a45960`, `0x5b26b00`,
  `0x5b6e420`.

| Category | Windows | FDE bytes | LSDA bytes | Total |
| --- | ---: | ---: | ---: | ---: |
| `open.equal` | `24` | `1,864` | `704` | `2,568 B` |
| `open.padding` | `2` | `152` | `21` | `173 B` |
| `improved.equal` | `1` | `84` | `53` | `137 B` |
| **Total** | **`27`** | **`2,100`** | **`778`** | **`2,878 B`** |

Resulting `transport` unwind coverage via `tools/unwind_registry.py`:
- **First-party `transport` (`245` windows):** **`245 / 245` (`100.0%`) — ALL `245` `equal`** (`0` padding, `0` open, `0` call-site/CFA diffs).
- **All `transport` (`551` windows, FP + dependency):** **`551 / 551` (`100.0%`)** (`548` equal + `3` padding, `0` open, `0` call-site/CFA diffs).

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-transport-wave5/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_unwind_sweep_transport_wave5_3911_115.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O tools/unwind_registry.py --summary
```

All `6 / 6` negative controls (`equal record digest altered`, `equal window relabelled padding`,
`prior already equal`, `one equal window dropped`, `duplicate window row`,
`differing window claimed equal`) are rejected.
