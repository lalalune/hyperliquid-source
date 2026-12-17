# RE-008-node115-consensus-identity-batch-31

Clean-room Rust 1.95.0 reconstruction of **68** previously unregistered first-party Linux x86-64 Node #115 `consensus` (`#3926`) `<T as serde::Serialize>::serialize` `.eh_frame` FDEs (**`+54,196 B`**, **`51,785 / 54,196 B = 95.55%` raw-equal**, **`667` relocations**, **`0` non-relocation diffs**, **`21` unique compiled bodies**).

## Target & Provenance

- **Target binary:** `artifacts/node/115/hl-node` (Linux x86-64 ELF)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component / Issue:** `consensus` (`#3926`)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`
- **Dependencies (`0` `crates.io` registry entries in `Cargo.lock`, `#![forbid(unsafe_code)]`):**
  - Local path crate `base_l1map` mirroring Node #115's `base/src/l1_map` crate boundary.
  - Vendored `rmp-serde = "=1.3.0"`, `rmp = "=0.8.15"`, `serde = "=1.0.229"`, `tikv-jemallocator = "=0.6.0"` via `[patch.crates-io]` into `src/*/vendor/`.

## Reconstructed Families

- **`ValueState<A, B, S>::serialize`** (`37` FDEs, `28,164 B`, authenticated keys `vks`, `hvs`): 6 `(A, B)` stride pairs across `Vec<u8>` (`832..862 B`) and `&mut BufWriter<File>` (`647..677 B`).
- **`UniqueKeyState<V, A, B, S>::serialize`** (`29` FDEs, `24,852 B`, authenticated keys `qst`, `vts`, `Q`, `N`): 5 `QuorumStatus<V>` layouts (`()`, `B32`, `Hash` via `to_hex_raw`, `UserUsd`, `VoteGlobalAction`/`V134`) across `Vec<u8>` (`1,014..1,162 B`) and `&mut BufWriter<File>` (`630..730 B`).
- **`VoteTrackerInner<P, K, V, A, B, S>::serialize`** (`2` FDEs, `1,180 B`, authenticated keys `name`, `hsc`, `i`): `0x3684750` (`583 B`, stride `64 B`) and `0x3686540` (`597 B`, stride `272 B`).

## Verification & Controls

- Deterministic double-rebuild under isolated empty `CARGO_HOME` (`bodies.bin` SHA-256 `96218d5c003d1a01cf9326fc15bba1b73b3fe44b84327a2d8223e7cd2105288d` on both runs).
- Single-byte non-relocation corruption controls rejected on all 68 FDEs (3 sites/FDE = 204 flips).
- Source-mutation negative control (`vks` -> `vkx`) rejected by `verify.py --check-mutation`.
- Raw verification log: [offline.log](offline.log).

## Windows (68 FDEs, 54,196 B)

| VA | Size | Family | Relocs | Raw-Equal | Non-Reloc Diffs |
| --- | ---: | --- | ---: | ---: | ---: |
| `0x289c690` | 853 B | `ValueState` | 7 | 825 B | 0 |
| `0x289c9f0` | 671 B | `ValueState` | 8 | 639 B | 0 |
| `0x289ced0` | 668 B | `ValueState` | 8 | 636 B | 0 |
| `0x289d170` | 851 B | `ValueState` | 7 | 823 B | 0 |
| `0x289d950` | 666 B | `ValueState` | 8 | 634 B | 0 |
| `0x289dbf0` | 677 B | `ValueState` | 8 | 645 B | 0 |
| `0x289dea0` | 666 B | `ValueState` | 8 | 634 B | 0 |
| `0x289e140` | 851 B | `ValueState` | 7 | 823 B | 0 |
| `0x289e6e0` | 851 B | `ValueState` | 7 | 823 B | 0 |
| `0x289ea40` | 856 B | `ValueState` | 7 | 828 B | 0 |
| `0x289efe0` | 647 B | `ValueState` | 8 | 615 B | 0 |
| `0x289f270` | 862 B | `ValueState` | 7 | 835 B | 0 |
| `0x289f5d0` | 832 B | `ValueState` | 7 | 804 B | 0 |
| `0x289f910` | 666 B | `ValueState` | 8 | 634 B | 0 |
| `0x28a0b10` | 630 B | `UniqueKeyState` | 12 | 582 B | 0 |
| `0x28a1040` | 710 B | `UniqueKeyState` | 13 | 659 B | 0 |
| `0x28a1310` | 1162 B | `UniqueKeyState` | 12 | 1115 B | 0 |
| `0x28a17a0` | 664 B | `UniqueKeyState` | 14 | 608 B | 0 |
| `0x28a1a40` | 1014 B | `UniqueKeyState` | 12 | 967 B | 0 |
| `0x28a1e40` | 1162 B | `UniqueKeyState` | 12 | 1115 B | 0 |
| `0x28a2830` | 710 B | `UniqueKeyState` | 13 | 659 B | 0 |
| `0x28a2db0` | 1062 B | `UniqueKeyState` | 13 | 1010 B | 0 |
| `0x28a3490` | 664 B | `UniqueKeyState` | 14 | 608 B | 0 |
| `0x28a3730` | 1062 B | `UniqueKeyState` | 13 | 1010 B | 0 |
| `0x28a3b60` | 664 B | `UniqueKeyState` | 14 | 608 B | 0 |
| `0x28a3e00` | 1162 B | `UniqueKeyState` | 12 | 1114 B | 0 |
| `0x28a4aa0` | 630 B | `UniqueKeyState` | 12 | 582 B | 0 |
| `0x28a4d20` | 730 B | `UniqueKeyState` | 13 | 679 B | 0 |
| `0x28a5000` | 1062 B | `UniqueKeyState` | 13 | 1010 B | 0 |
| `0x28a5430` | 630 B | `UniqueKeyState` | 12 | 582 B | 0 |
| `0x28a56b0` | 1014 B | `UniqueKeyState` | 12 | 968 B | 0 |
| `0x367a0f0` | 856 B | `ValueState` | 7 | 835 B | 0 |
| `0x367a450` | 862 B | `ValueState` | 7 | 841 B | 0 |
| `0x367a9f0` | 677 B | `ValueState` | 8 | 651 B | 0 |
| `0x367aca0` | 832 B | `ValueState` | 7 | 811 B | 0 |
| `0x367b220` | 647 B | `ValueState` | 8 | 621 B | 0 |
| `0x367b4b0` | 851 B | `ValueState` | 7 | 830 B | 0 |
| `0x367ba50` | 666 B | `ValueState` | 8 | 640 B | 0 |
| `0x367bcf0` | 666 B | `ValueState` | 8 | 640 B | 0 |
| `0x367bf90` | 851 B | `ValueState` | 7 | 830 B | 0 |
| `0x367c2f0` | 671 B | `ValueState` | 8 | 645 B | 0 |
| `0x367c590` | 851 B | `ValueState` | 7 | 830 B | 0 |
| `0x367cb30` | 666 B | `ValueState` | 8 | 640 B | 0 |
| `0x3681fb0` | 730 B | `UniqueKeyState` | 13 | 686 B | 0 |
| `0x3684750` | 583 B | `VoteTrackerInner` | 11 | 547 B | 0 |
| `0x3686540` | 597 B | `VoteTrackerInner` | 11 | 561 B | 0 |
| `0x5366660` | 862 B | `ValueState` | 7 | 839 B | 0 |
| `0x53669c0` | 856 B | `ValueState` | 7 | 833 B | 0 |
| `0x5366d20` | 671 B | `ValueState` | 8 | 643 B | 0 |
| `0x5366fc0` | 851 B | `ValueState` | 7 | 828 B | 0 |
| `0x53677a0` | 851 B | `ValueState` | 7 | 828 B | 0 |
| `0x5367b00` | 666 B | `ValueState` | 8 | 638 B | 0 |
| `0x5367da0` | 851 B | `ValueState` | 7 | 828 B | 0 |
| `0x5368100` | 677 B | `ValueState` | 8 | 649 B | 0 |
| `0x53685f0` | 647 B | `ValueState` | 8 | 619 B | 0 |
| `0x5368ac0` | 853 B | `ValueState` | 7 | 830 B | 0 |
| `0x5368e20` | 666 B | `ValueState` | 8 | 639 B | 0 |
| `0x536c740` | 710 B | `UniqueKeyState` | 13 | 666 B | 0 |
| `0x536ca10` | 1062 B | `UniqueKeyState` | 13 | 1021 B | 0 |
| `0x536d0f0` | 630 B | `UniqueKeyState` | 12 | 587 B | 0 |
| `0x536d620` | 1162 B | `UniqueKeyState` | 12 | 1125 B | 0 |
| `0x536dab0` | 1014 B | `UniqueKeyState` | 12 | 977 B | 0 |
| `0x536deb0` | 630 B | `UniqueKeyState` | 12 | 587 B | 0 |
| `0x536e3e0` | 664 B | `UniqueKeyState` | 14 | 616 B | 0 |
| `0x536e680` | 1062 B | `UniqueKeyState` | 13 | 1021 B | 0 |
| `0x536eab0` | 664 B | `UniqueKeyState` | 14 | 617 B | 0 |
| `0x536f000` | 630 B | `UniqueKeyState` | 12 | 587 B | 0 |
| `0x536f280` | 1162 B | `UniqueKeyState` | 12 | 1125 B | 0 |
