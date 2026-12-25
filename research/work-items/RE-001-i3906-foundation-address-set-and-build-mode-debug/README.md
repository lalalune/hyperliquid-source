# RE-001-i3906-foundation-address-set-and-build-mode-debug

Independent Rust 1.95.0 thin-LTO reconstruction and deterministic double-build verification of two uncovered Node `#115` `foundation` (`#3906`) `.eh_frame` FDEs (`+1,081 B` net-new `.text`, `958 / 1,081 B = 88.62%` raw-equal, `31` ELF relocations, `0` non-relocation differences).

## Target binding

- **Artifact:** Linux x86-64 `hl-node` release `#115`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`#3906`)
- **`bodies.bin` SHA-256:** `822253cb072b8df9aa9640b6d6b0cf7e609f4a816c880624f7418f34db43cfa3` (`1,081 B`)

## Matched windows

| Window ID | Target VA Range | Length | Raw-Equal | ELF Relocs | Non-Reloc Diffs | Source SHA-256 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-fp-foundation-build-mode-debug-156f110` | `0x156f110..0x156f383` | `627 B` | `547 / 627 B` (`87.24%`) | `20` | `0` | `8e8b4fd033b62e19...` |
| `node115-fp-foundation-btreeset-addr-array-from-iter-5349620` | `0x5349620..0x53497e6` | `454 B` | `411 / 454 B` (`90.53%`) | `11` | `0` | `690ed1a6e8995a56...` |
| **Total** | **2 complete FDEs** | **`1,081 B`** | **`958 / 1,081 B` (`88.62%`)** | **`31`** | **`0`** | — |

## Observations vs. inferred stand-ins

### Binary-grounded observations
- **`0x156f110..0x156f383` (`627 B`):** Derived `core::fmt::Debug::fmt` for a 3-variant enum (`0 => "Test"`, `1 => "Debug"`, `2 => "Release"`):
  - Variant `0` (`Test`) formats a single tuple payload via `<&Crate as core::fmt::Debug>::fmt` (`0x1534270`, 13 workspace crates).
  - Variants `1` (`Debug`) and `2` (`Release`) each format a 2-variant `#[repr(u8)]` payload enum (`0 => "Study"`, `1 => "Live"`, encoded via `xor $0x5` length selection).
  - Both compact (`{:?}`) and pretty/alternate (`{:#?}` via `PadAdapter` vtable `0x64078f8`) paths match byte-for-byte outside the 20 ELF relocations.
- **`0x5349620..0x53497e6` (`454 B`):** `<BTreeSet<[u8; 20]> as FromIterator<[u8; 20]>>::from_iter` for `core::array::IntoIter<[u8; 20], N>`:
  - Computes alive slice length `end - start`, multiplies by `0x14` (20 B), allocates a temporary `Vec<[u8; 20]>`, copies the alive elements via `memcpy`, sorts with the 2-argument dead-arg-eliminated insertion sort (`0x53e5830`, `< 21` elements) or GOT-called `driftsort_main` (`0x36f6870` via `.got` `0x64e4de0`, `>= 21` elements), allocates a `0xe8`-byte `LeafNode`, and builds the set via `bulk_push` (`0x4ca9730`).

### Inferred stand-ins & unknowns
- Type names `BuildMode`, `Mode`, and `Address` are descriptive names matching the observed variant strings (`Test`/`Debug`/`Release`, `Study`/`Live`), the known 13-variant `Crate` enum (`0x1534270`), and the 20-byte element stride (`0x14`).
- `arr2` uses array length `N = 2` as a representative fixed-size array iterator; any `N` where `IntoIter<[u8; 20], N>` does not trigger constant-length dead-code elimination emits the same `FromIterator` body.

## Build, controls, and reproduction

The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).

```bash
python3 -O -B research/work-items/RE-001-i3906-foundation-address-set-and-build-mode-debug/verify.py --rebuild --double-build
python3 -O -B -m unittest tests/test_foundation_i3906_address_set_and_build_mode_debug_115.py
```

Negative controls verified on every rebuild:
1. Compiled source mutations (`--features control_rename_release` and `--features control_addr_len_16`): `2/2` rejected.
2. Non-relocation single-byte flips (first, middle, last non-reloc byte per window): `6/6` rejected.
3. Single relocation omission (every relocation individually removed): `31/31` rejected.
4. `cargo +1.95.0 test --lib --offline --locked -p addr_set -p build_mode` (`-D warnings`): unit tests pass.
