# RE-005 · Unwind records and exception tables of 13 serialization windows (Wave 3)

- **Component:** `serialization` (acceptance issue #3907, audit #3929; identity gate stays open pending final 7 FDEs and audited denominator closure)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, pure offline `rustc` harnesses (zero external crates / zero `crates.io` registry dependencies)
- **Claim status:** Observation (byte-for-byte `.eh_frame` CIE/FDE, `.eh_frame_hdr`, and `.gcc_except_table` LSDA comparison of 13 disjoint registered `serialization` windows across 4 source packets). No new code window is registered and no gate is flipped.

## Result (`records.json`, `offline.log`)

Extends `serialization` unwind/LSDA coverage beyond
[RE-005-node115-bincode-fork-unwind-records](../RE-005-node115-bincode-fork-unwind-records/README.md) (`65`w),
[RE-005-node115-bincode-fork-container-unwind-records](../RE-005-node115-bincode-fork-container-unwind-records/README.md) (`25`w),
[RE-005-node115-serialization-unwind-wave1](../RE-005-node115-serialization-unwind-wave1/README.md) (`48`w), and
[RE-005-node115-serialization-unwind-wave2](../RE-005-node115-serialization-unwind-wave2/README.md) (`51`w)
by **13 disjoint windows** (**189 → 202 / 202 = 100.00%** of all registered `serialization` windows):

| Check per window | Equal |
| --- | ---: |
| Compiled body equals target outside relocation fields (binding) | 13 / 13 |
| FDE address range equals window size (`12,189 B` code total) | 13 / 13 |
| `.eh_frame_hdr` search-table entry points at that FDE | 13 / 13 |
| CIE record byte-for-byte (`zR`: 8/8; `zPLR` outside 4-B personality ptr: 5/5) | 13 / 13 |
| `zPLR` personality pointer resolves to Rust personality slot `0x64efa28` | 5 / 5 |
| FDE call-frame program byte-for-byte (`731 B` CFA total) | 13 / 13 |
| `.gcc_except_table` LSDA byte-for-byte (`147 B` LSDA total) | 5 / 5 |
| Deterministic `--rebuild` matches committed `records.json` | 13 / 13 |
| Negative corruption controls rejected (`--self-test`) | 6 / 6 |

Packets covered (4):
- `RE-005-node115-serialization-forward-frame-encoders` (3w: `0x581dc30`, `0x581ec90`, `0x581f160`)
- `RE-005-node115-serialization-codec-wave4` (3w: `0x26e5710`, `0x4fb5ce0`, `0x5822c50`)
- `RE-005-node115-serialization-codec-wave5` (4w: `0x2ce1730`, `0x2ceaf00`, `0x4de6210`, `0x5aabd20`)
- `RE-005-node115-serialization-codec-wave6` (3w: `0x4fb7760`, `0x4fbb010`, `0x5aac7c0`)

## Reproduce

```sh
p=research/work-items/RE-005-node115-serialization-unwind-wave3
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --self-test            # offline check + 6 corruption controls
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --rebuild --self-test  # full rustc 1.95.0 live rebuild + check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serialization_unwind_wave3_115 -v
(cd $p && sha256sum -c MANIFEST.sha256)
```
