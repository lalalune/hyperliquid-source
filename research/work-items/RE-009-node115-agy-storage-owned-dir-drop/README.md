# RE-009 #3910: OwnedDbDir ArcInner drop glue (`0x1696780`, 231 B)

- **Component:** `storage` (issue #3910).
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically as data; never executed.
- **Window:** `0x1696780..0x1696867` (231 B complete `.eh_frame` FDE, `core::ptr::drop_in_place<alloc::sync::ArcInner<OwnedDbDir>>`).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021`, `-Copt-level=3`, `-Coverflow-checks=yes`, `-Clto=thin`, `-Ccodegen-units=16`. Zero Cargo/registry dependencies (pure stdlib + zero-dep `GlobalAlloc` jemalloc ABI shim).

## Root Cause of the Prior 219 vs 231 B Gap

[RE-009-node115-owned-dir-lifetime](../RE-009-node115-owned-dir-lifetime/README.md) previously matched
`OwnedDbDir::new` (`0x16961b0`, 1,401 B) and `drop_in_place<Singleton>` (`0x1696730`, 79 B), but produced 219 B
instead of 231 B for `drop_in_place<ArcInner<OwnedDbDir>>` (`0x1696780`) because `BUILD_MODE` (`LazyLock`) was in
the same crate/CGU as `OwnedDbDir`, preventing LLVM from keeping the tail-call `jmp [rip+...] # _rjem_sdallocx`
(+9 B epilogue duplication + 3 B near-jump widening = +12 B).

Placing the private `static BUILD_MODE: LazyLock<[u64; 3]>` and `Singleton` in an upstream `base` crate
(`harness/base.rs`) with `OwnedDbDir` in `db` (`harness/db.rs`) compiled via `-Clinker-plugin-lto` and linked with
`-Clto=thin` reproduces the exact 231-byte function body (and exact FDE + LSDA unwind record):

- **Code identity:** `231/231 B` extent, `175/231 B` raw-equal, **`175/175 B` fixed-equal outside 14 bound ELF relocations (`0` non-relocation diffs)**.
- **Relocations:** All 14 ELF64 relocations (`PC32`, `PLT32`, `GOTPCREL`) resolve to their pinned `#115` destinations (`BUILD_MODE` at `0x64f01c0` / `+0x18` Once state at `0x64f01d8`, `_rjem_sdallocx` GOT `0x64df4a0`, `Singleton::drop` GOT `0x64e10a0`, `Once::call` GOT `0x64df9f0`, `drop_in_place<Singleton>` `0x1696730`, `panic_in_cleanup` GOT `0x64df4c0`, `_Unwind_Resume@plt` `0x63f0a50`, LazyLock closure vtable `0x63fe250`, Location `0x63fe278`).
- **Unwind identity:** Exact FDE, CIE, CFA program, personality, LSDA call sites, and `.eh_frame_hdr` entry (0 padding diffs; verified via `RE-006-node115-transport-unwind-closure-dec24/closure.py`).
- **Negative controls:** All 175 single-bit fixed-byte flips, all 14 dropped relocations, shifted relocation, truncated body, and source mutation `neg_pub_static` (`pub static BUILD_MODE` -> 222 B != 231 B) are rejected.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-009-node115-agy-storage-owned-dir-drop/verify.py --rebuild --check
(cd research/work-items/RE-009-node115-agy-storage-owned-dir-drop && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest tests.test_agy_storage_owned_dir_drop_115 -v
```
