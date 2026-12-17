# RE-005 · Unwind records and exception tables of 51 serialization windows (Wave 2)

- **Component:** `serialization` (acceptance issue #3907, audit #3929; identity gate stays open pending remaining FDEs, relocation placements, and denominator closure)
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, offline ThinLTO + `tikv-jemallocator` `0.6.0` release builds (no `crates.io` registry dependencies)
- **Claim status:** Observation (byte-for-byte `.eh_frame` CIE/FDE, `.eh_frame_hdr`, and `.gcc_except_table` LSDA comparison of 51 disjoint registered `serialization` windows across 19 source packets). No new code window is registered and no gate is flipped.

## Result (`records.json`, `offline.log`)

Extends `serialization` unwind/LSDA coverage beyond
[RE-005-node115-bincode-fork-unwind-records](../RE-005-node115-bincode-fork-unwind-records/README.md) (`65` windows),
[RE-005-node115-bincode-fork-container-unwind-records](../RE-005-node115-bincode-fork-container-unwind-records/README.md) (`25` windows), and
[RE-005-node115-serialization-unwind-wave1](../RE-005-node115-serialization-unwind-wave1/README.md) (`48` windows)
by **51 disjoint windows** across 19 packets (**138 → 189**, closing **100.00%** of the 189-window baseline):

| Check per window | Equal |
| --- | ---: |
| Compiled body equals target outside relocation fields (binding) | 51 / 51 |
| FDE address range equals window size (`13,480 B` code total) | 51 / 51 |
| `.eh_frame_hdr` search-table entry points at that FDE | 51 / 51 |
| CIE record byte-for-byte (`zR`: 40/40; `zPLR` outside 4-B personality ptr: 11/11) | 51 / 51 |
| `zPLR` personality pointer resolves to Rust personality slot `0x64efa28` | 11 / 11 |
| FDE call-frame program byte-for-byte (`1,773 B` CFA total) | 51 / 51 |
| `.gcc_except_table` LSDA byte-for-byte (`286 B` LSDA total) | 11 / 11 |
| Negative corruption controls rejected (`--self-test`) | 6 / 6 |

### Notable binary-grounded findings

- **`0x5824340` and `0x58258f0` (`RE-005-node115-bincode-vec-decode`):** As established in `RE-005-node115-bincode-fork-container-unwind-records`, the `0x5825000` `Vec<T>` decoder group shares a CGU with `u64::decode` (`0x5821250`), so LLVM knows the length decode is `nounwind` and omits the leading call-site row from `.gcc_except_table`. Rebuilding via `RE-005-node115-bincode-fork-container-unwind-records/harness` with `--cfg apart="element"` reproduces both code bytes and exact 3-row LSDAs byte-for-byte (`17 B` each).
- **`0x1609960` (`drop_in_place::<std::io::Error>`, `RE-002-node115-bincode-io-error-link`):** This is the sole `zPLR` FDE and the final FDE of the `z_forks/bincode-fork` CGU object in node `#115` (`0x10635b4..0x106360c`, `88 B`), so LLD preserves its 8-byte object-end FDE padding verbatim (`target_last_in_object = true`), matching our compiled `.o` FDE byte-for-byte with zero stripping (`7` trailing `DW_CFA_nop` bytes) and exact LSDA (`13 B`).
- **8 twin windows (`RE-001-node115-upper-twins-3`):** Bind to the verified compiled `zR` unwind records of their exact sibling copies `0x1609310` (`19 B`) and `0x1609930` (`47 B`) in `RE-005-node115-bincode-fork-unwind-records`, verified against each twin's `#115` FDE and `.eh_frame_hdr` entry.

Packets covered (19): `RE-001-node115-upper-twins-3` (8w), `RE-005-i3907-serialization-drop-and-vec-decode-wave1` (7w, 1 LSDA), `RE-005-i3907-serialization-size-encoders-wave1` (7w), `RE-008-node115-newtype-deserialize-forwarders` (6w), `RE-005-node115-serialization-upstream-seq-varint` (5w), `RE-005-i3907-serialization-drops-and-decoders-wave2` (3w, 1 LSDA), `RE-005-i3907-serialization-vec-decoders-and-encoders-wave3` (2w, 1 LSDA), `RE-005-node115-bincode-vec-decode` (2w, 2 LSDA), `RE-002-node115-bincode-io-error-link` (1w, 1 LSDA), `RE-005-node115-serialization-abci-greeting-decode-from-slice` (1w, 1 LSDA), `RE-005-node115-serialization-datetime-decode` (1w), `RE-005-node115-serialization-evmkvs-decode-from-slice` (1w, 1 LSDA), `RE-005-node115-serialization-key32-arc-vec-decode` (1w, 1 LSDA), `RE-005-node115-serialization-peer-entry-decode` (1w), `RE-005-node115-serialization-u64-key32-decode-from-slice` (1w), `RE-005-node115-serialization-u8x2048-inline-usize-pair-decode` (1w), `RE-005-node115-serialization-vec-key32-arc-decode` (1w, 1 LSDA), `RE-005-node115-serialization-vec-t96-decode` (1w, 1 LSDA), `RE-005-node115-serialization-vec-u8-decode-232bd60` (1w).

## Limits

- Newly landed `serialization` packets added after this 189-window baseline (e.g. `RE-005-node115-serialization-forward-frame-encoders` and any remaining FDEs closed in `#3907`) will be covered in a follow-up wave.
- `RE-005-node115-serialization-vec-u8-decode-232bd60` uses `-Zmir-opt-level=1` with `RUSTC_BOOTSTRAP=1` exactly as recorded in its original packet.

## Reproduce

```sh
p=research/work-items/RE-005-node115-serialization-unwind-wave2
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --self-test            # offline check + 6 corruption controls
PYTHONDONTWRITEBYTECODE=1 python3 $p/verify.py --rebuild --self-test  # full offline rebuild + check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serialization_unwind_wave2_115 -v
(cd $p && sha256sum -c MANIFEST.sha256)
```
