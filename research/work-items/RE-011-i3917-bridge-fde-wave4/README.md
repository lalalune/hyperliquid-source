# RE-011-i3917-bridge-fde-wave4 — Clean-Room `rustc 1.95.0` Reconstruction of 4 First-Party `bridge` FDEs (`#3917`, Node `#115`)

- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Component / Issue:** `bridge` (`#3917`).
- **Scope:** Clean-room `#![forbid(unsafe_code)]` `rustc +1.95.0` ThinLTO + `tikv-jemallocator = "=0.6.0"` offline-locked reconstruction and zero-peeking relocation placement of **4** previously uncompared, disjoint first-party `bridge` FDEs (**`2,377 B` total**, **`2,369 / 2,377 B = 99.66%` raw-equal**, **`2 / 4` FDEs `100.00%` raw-equal (`1,271 B`)**, **`29 / 31` zero-peeking relocations placed**, **`0` non-relocation byte diffs**).

## Reconstructed FDEs

| Window ID | Address Range | Size | CGU | Relocs Placed | Raw-Equal | Role |
|---|---|---:|---:|---:|---:|---|
| `node115-i3917-bridge-w4-3f0e920` | `0x3f0e920..0x3f0eb08` | 488 B | 16 | 6 / 7 | 484 / 488 B (99.18%) | Quorum vote wrapper returning `Option<u64>` and dropping `VoterSetsA` |
| `node115-i3917-bridge-w4-3f0eb10` | `0x3f0eb10..0x3f0ed7a` | 618 B | 16 | 6 / 7 | 614 / 618 B (99.35%) | Quorum vote wrapper returning `Option<([u8; 32], [u8; 32])>` and dropping `VoterSetsB` |
| `node115-i3917-bridge-w4-5345700` | `0x5345700..0x534589f` | 415 B | 4 | **9 / 9** | **415 / 415 B (100.00%)** | `BTreeSet<[u8; 20]>::from_iter(L1Map<[u8; 20], ()>::cloned_keys)` |
| `node115-i3917-bridge-w4-5b9dab0` | `0x5b9dab0..0x5b9de08` | 856 B | 16 | **8 / 8** | **856 / 856 B (100.00%)** | `Vec<[u8; 20]>::spec_from_iter_nested(L1Map<[u8; 20], ()>::cloned_keys)` |
| **Total** | | **2,377 B** | | **29 / 31** | **2,369 / 2,377 B (99.66%)** | **0 non-relocation diffs** |

## Zero-Peeking Relocation Witnesses

Every placed relocation displacement (`S + A - P`) is computed strictly from non-`bridge` registered windows, unique `.rela.dyn` `R_X86_64_RELATIVE` GOT slots, `.rela.plt` (`_Unwind_Resume@plt`), or the intra-packet `0x5b9dab0` FDE — with zero reading of target `.text` bytes for prediction:

- `_rjem_malloc@got` (`0x64df480` -> unique `.rela.dyn` for `node115-native-w3-tls-0315`)
- `_rjem_sdallocx@got` (`0x64df4a0` -> unique `.rela.dyn` for `node115-native-w3-tls-0320`)
- `handle_alloc_error@got` (`0x64df490` -> unique `.rela.dyn` for `node115-reserve-failure-141e251`)
- `raw_vec::handle_error@got` (`0x64df498` -> unique `.rela.dyn` for `node115-std-141e264`)
- `panic_in_cleanup@got` (`0x64df4c0` -> unique `.rela.dyn` for `node115-std-1680cab`)
- `driftsort_main@got` (`0x64e4e08` -> unique `.rela.dyn` for `node115-coll-w12-36e2eb0`)
- `_Unwind_Resume@plt` (`0x63f0a50` via `.rela.plt` / `.dynsym` / `.dynstr` / `.plt`)
- Registered non-`bridge` callees: `node115-w20-sysroot-mono-3911120` (`0x3911120`), `node115-w20-sysroot-mono-3909ff0` (`0x3909ff0`), `node115-rsc-3f46120` (`0x3f46120`), `node115-rust-vendor-w7-rust-alloc-4ca9730` (`0x4ca9730`), `node115-w20-sysroot-mono-5138730` (`0x5138730`), `node115-fp-consensus-53e5830` (`0x53e5830`), `node115-coll-w12-5963a10` (`0x5963a10`).
- Intra-packet callee: `0x5345700` -> `0x5b9dab0` (`node115-i3917-bridge-w4-5b9dab0`).
- Honestly remaining masked relocations (`2 / 31`): unregistered inner vote-tracker callees in `0x3f0e920` (`+0x33`) and `0x3f0eb10` (`+0x33`).

## Exception tables of `0x3f0e920` and `0x3f0eb10` (#11364)

The code of both vote wrappers matched, but their `.gcc_except_table` records did not
([RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md), result `call-site-ranges`).
In #115 each table starts with a row without landing pad for `0..0x90` (`0..0xe0`), which covers the call to the
inner vote function at `+0x32`. The first build compiled the placeholder inner functions in the wrappers' codegen
unit, so LLVM saw that they cannot unwind and left the row out. They now sit in a module of their own, `inner`, and
so in another unit, in both `w4_a` and `w4_b`: the records of both bins equal #115 (16 units, Linux,
`tools/unwind_compare_115.py`). The code of the four windows is unchanged.

## Verification & Negative Controls

```bash
python3 -O research/work-items/RE-011-i3917-bridge-fde-wave4/verify.py --double-build --test-rust
python3 -O -m unittest -v tests/test_bridge_i3917_fde_wave4_115.py
```

- Clean-room `#![forbid(unsafe_code)]`, 0 warnings, offline `--locked` Rust unit tests (`2/2 PASS`), independent `--double-build` determinism verified bit-for-bit.
- Negative controls: `+8 B` target-VA shift on all `29/29` placed relocations, `1`-bit flip and byte reversal on all `4/4` FDEs, zero-overlap against `byte_progress.load_registry(ROOT)`, and component-scoped `byte_progress.load_coverage` verification.
- **Honest gaps:** `bridge` full-scope `identity` gate remains `false` pending the remaining uncompared `bridge` FDEs and whole-ELF linking/placement.
