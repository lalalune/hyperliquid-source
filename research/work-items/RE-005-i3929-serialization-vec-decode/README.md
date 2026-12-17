# RE-005: Node #115 `serialization` (`bincode_fork`) `Vec<T>` Decode Family (+13 FDEs, +8,214 B)

- **Target**: Linux x86-64 `artifacts/node/115/hl-node` (`105,896,032` bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component**: `serialization` (`bincode_fork`, first-party, no `dependency` attribution).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `-C opt-level=3 -C overflow-checks=yes -C lto=thin`, `tikv-jemallocator = 0.6.0`, `#![forbid(unsafe_code)]`.
- **Static analysis only**: The captured binary is neither executed nor emulated.

## Summary

Matches **13 brand-new unmatched first-party `serialization` (`bincode_fork`) `.eh_frame` `.text` FDEs (`+8,214 B`)** at **100.00% relocation-qualified compiled-byte identity** (`0` non-relocation diffs, `7,783 / 8,214 = 94.75%` raw-equal bytes, `118` relocation spans / `472 B`, `0` overlaps with `research/byte-windows.json`, Batches 1–2, or peer `consensus` Batch 2 `#153` which claims `0x5824340`, `0x58258f0`, and `0x5825e60`):

- **12 indirect `bincode_fork::decode_vec_with` monomorphizations (`7,575 B`, 9 relocs each)** across 6 `!Drop` element layouts (CGU 1 `0x232be90..0x232d743` and CGU 2 `0x58251a0..0x58263bf`):
  - `size=96, align=8` (`5 × 687 B = 3,435 B`): `0x232be90`, `0x232c5f0`, `0x232d270`, `0x5825bb0`, `0x5826110`
  - `size=104, align=8` (`1 × 693 B = 693 B`): `0x232c8a0`
  - `size=72, align=8` (`1 × 642 B = 642 B`): `0x232cfe0`
  - `size=24, align=8` (`2 × 578 B = 1,156 B`): `0x232cd90`, `0x58251a0`
  - `size=32, align=1` (`1 × 555 B = 555 B`): `0x232c3c0`
  - `size=32, align=8` (`2 × 547 B = 1,094 B`): `0x232cb60`, `0x232d520`
- **1 direct internalized `<Vec<T> as bincode_fork::Decode>::decode` monomorphization (`639 B`, 10 relocs)**:
  - `size=72, align=8` (`639 B`): `0x58253f0`

### Key Binary Findings Resolved
1. `claim_container_read<T>(len)` on `trait Decoder` checks `self.config().limit().is_some()` (`cmp qword [r15], 0; je`) before `len.checked_mul(size_of::<T>())` and delegating to `self.claim_bytes_read(bytes)` (`.ok_or_else(|| DecodeError::LimitExceeded)?`, loading `limit` into `rcx` before updating `bytes_read`).
2. `unclaim_bytes_read(size_of::<T>())` subtracts `self.bytes_read -= n` under `-C overflow-checks=yes`, emitting `panic_const_sub_overflow` with `bincode-fork` `Location` metadata.
3. Preallocation caps `Vec::with_capacity` at `len.min(MAX_PREALLOCATION_SIZE / size_of::<T>())` (`1 MiB / size_of::<T>()`), calling cross-CGU `RawVec::grow_one` via `GOTPCREL`.

## Remaining Scope

`serialization.identity` remains `false`: `Drop` `Vec<T>` decoders, `BTreeMap`/`BTreeSet` encoders, `decode_from_slice` instantiations, `SizeWriter` composites, and independent relocation placement on newly added windows remain open for subsequent batches.

## Verification

```bash
(cd research/work-items/RE-005-i3929-serialization-vec-decode && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-005-i3929-serialization-vec-decode/rebuild.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_serialization_i3929_vec_decode_115.py
```
