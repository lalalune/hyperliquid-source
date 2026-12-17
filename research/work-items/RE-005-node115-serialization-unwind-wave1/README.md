# RE-005 · Unwind records and exception tables of 48 serialization windows (Wave 1)

- **Component:** `serialization` (acceptance issue #3907, audit #3929; identity gate stays open pending remaining FDEs, unwind Wave 2, relocation placements, and denominator closure)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0`
- **Claim status:** Observation (byte-for-byte `.eh_frame` CIE/FDE, `.eh_frame_hdr`, and `.gcc_except_table` LSDA comparison of 48 already-registered `serialization` windows against their 15 committed `rustc` source harnesses). No new code window is registered and no gate is flipped.

## Result (`records.json`, `offline.log`)

Extends `serialization` unwind/LSDA coverage beyond the 65 windows in
[RE-005-node115-bincode-fork-unwind-records](../RE-005-node115-bincode-fork-unwind-records/README.md) and the 25
windows in
[RE-005-node115-bincode-fork-container-unwind-records](../RE-005-node115-bincode-fork-container-unwind-records/README.md)
by **48 disjoint windows** across 15 packets (**90 → 138** of 189 registered `serialization` windows):

| Check per window | Equal |
| --- | ---: |
| Compiled body equals target outside relocation fields (binding) | 48 / 48 |
| FDE address range equals window size | 48 / 48 |
| `.eh_frame_hdr` search-table entry points at that FDE | 48 / 48 |
| CIE record byte-for-byte (`zR`: 35/35; `zPLR` outside 4-B personality ptr: 13/13) | 48 / 48 |
| `zPLR` personality pointer resolves to Rust personality slot `0x64efa28` | 13 / 13 |
| FDE call-frame program byte-for-byte (after stripping LLVM's 4-B last-in-object pad) | 48 / 48 |
| `.gcc_except_table` LSDA byte-for-byte (after stripping 0..3 trailing 0x00 align bytes in `.o`) | 13 / 13 |
| Negative corruption controls rejected (`--self-test`) | 6 / 6 |

Packets covered (15): `tree-encoders` (9w, 9 LSDA), `signed-deque-encoders` (6w), `block-record-writers` (5w),
`addr20-signature-decode` (4w), `newtype-u8x32-decode` (4w), `size-frontier-wave1` (4w, 1 LSDA),
`composite-vec-encoders` (3w), `enum-size-encoders` (3w), `size-record-encoders` (3w),
`address-set-encoders` (2w, 2 LSDA), `peer-row-encoders` (1w, 1 LSDA), `enum3-size-encode` (1w),
`gossip-request-writer` (1w), `addr20-u64-decode` (1w), `u8x2048-usize-pair-decode` (1w).

## Limits

- The remaining 51 registered `serialization` windows (primarily `cargo`-harness packets and twin-backed packets) are
  deferred to Wave 2.
- `RE-005-node115-serialization-enum3-size-encode` (1 window) uses `-Zinline-mir=no -Zmir-opt-level=0` with
  `RUSTC_BOOTSTRAP=1` exactly as recorded in its original packet.

## Reproduce

```sh
p=research/work-items/RE-005-node115-serialization-unwind-wave1
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --self-test            # offline check + 6 corruption controls
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --rebuild --self-test  # full rustc 1.95.0 live rebuild + check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serialization_unwind_wave1_115 -v
(cd $p && sha256sum -c MANIFEST.sha256)
```
