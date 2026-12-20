# RE-002-i3929-rr03-public-deps-and-syslibs-audit

Binary-grounded **RR-03** (Public dependencies and system libraries) closure audit for Linux x86-64 **hl-node #115** (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Honest Status

- **RR-03 status:** `open` (honest bounded closure — zero premature claims).
- **Target binary:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Offline lockfile closure:** `src/hl-node/Cargo.lock` locks `386` packages with `0` external sources; `361/361` top-level `src/*/Cargo.lock` files have `0` external `crates.io`/`git+` sources.
- **`z_vendor` 131-crate partition:** `29/131` in `src/hl-node/Cargo.lock` · `31/131` already vendored in `src/*/vendor/` outside `hl-node` · `71/131` open (not yet vendored in `src/`).
- **System libraries (`DT_NEEDED` & `VERNEED`):** `7/7` `#115` `DT_NEEDED` libraries and `53/53` `VERNEED` version tags are verified present and ABI-satisfied on Ubuntu 24.04 (`RR-07` runtime base); `3/7` are linked by current `src/hl-node` (`4` remaining: `libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libm.so.6`).

## Target #115 `DT_NEEDED` and `VERNEED` Audit

| Shared Library (`DT_NEEDED`) | `#115` `VERNEED` Tags | Ubuntu 24.04 Runtime Satisfied | Current `src/hl-node` Linked |
| --- | ---: | --- | --- |
| `libstdc++.so.6` | `20` | `yes` | `open` |
| `libssl.so.3` | `1` | `yes` | `open` |
| `libcrypto.so.3` | `1` | `yes` | `open` |
| `libgcc_s.so.1` | `3` | `yes` | `yes` |
| `libm.so.6` | `2` | `yes` | `open` |
| `libc.so.6` | `25` | `yes` | `yes` |
| `ld-linux-x86-64.so.2` | `1` | `yes` | `yes` |

## Matched Dependency `.text` Coverage (Live Registry Snapshot)

| Dependency Category | Windows | Bytes |
| --- | ---: | ---: |
| `vendored-crates` | `54,024` | `21,280,282` |
| `first-party` | `15,881` | `11,953,066` |
| `native-libraries` | `12,346` | `7,132,652` |
| `rust-core` | `15,830` | `6,011,575` |
| `rust-alloc` | `9,112` | `5,795,574` |
| `rust-std` | `1,173` | `495,272` |
| `compiler-builtins` | `17` | `2,905` |
| `zstandard` | `2` | `2,418` |
| `socket2` | `2` | `454` |

## Remaining Open `RR-03` Work

1. Wire the `31` already-vendored `src/*/vendor/` `z_vendor` crates (`alloy-*`, `hashbrown-0.15.2`, `indexmap`, `rocksdb`, `revm-bytecode`, `rayon`, `sha2`, `tiny-keccak`, etc.) into `src/hl-node` as component integration expands.
2. Recover exact source revisions, licenses, and offline vendor trees for the `71` remaining `z_vendor` crates (`h2`, `hyper`, `axum`, `clap`, `openssl`, `revm-*`, `ark-*`, `jsonrpsee-*`, `log4rs`, `sysinfo`, etc.).
3. Link the remaining `4` native libraries (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libm.so.6`) cleanly inside `src/hl-node` without breaking `RR-07` offline `--network=none` builds.

## Verification & Controls

```bash
python3 research/work-items/RE-002-i3929-rr03-public-deps-and-syslibs-audit/audit.py --self-test
python3 -m unittest tests.test_i3929_rr03_public_deps_and_syslibs_115
```

`audit.py --self-test` verifies 6 fail-closed negative controls: premature `rr03_status=approved`, wrong `#115` SHA-256, dropped `z_vendor` crate, external `Cargo.lock` source, missing `DT_NEEDED` library, and tampered `VERNEED` tag.

`audit.py` reads ELF64 little-endian `DT_NEEDED`, GNU `VERNEED` (`.gnu.version_r`), and GNU `VERDEF` (`.gnu.version_d`) metadata using a strict stdlib-only pure-Python parser (`SHT_DYNAMIC`/`SHT_GNU_verneed`/`SHT_GNU_verdef` with linked `SHT_STRTAB`, plus `PT_DYNAMIC`+`PT_LOAD` fallback for section-stripped ELF64 binaries), so verification and unit tests run identically on macOS and minimal hosts where GNU `readelf` is absent. When `readelf` is present on `PATH`, `audit.py` cross-checks the pure-Python result against `readelf -d -V` (and falls back cleanly to the pure-Python parser if `readelf` is missing or fails).
