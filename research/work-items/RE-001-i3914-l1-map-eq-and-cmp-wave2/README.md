# RE-001 #3914 · Node #115 `L1Map::eq` & `L1Map::cmp` Wave 2 (`+124` FDEs / `+51,355 B`, `99.20%` Raw-Equal)

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All verification is static and offline; the captured node binary is never executed.

## Scope

Independently reconstructs **124 previously uncompared, zero-overlap first-party Node #115 FDEs
(`+51,355 B`: all 124 `foundation` `base/src/l1_map/`; 15 were first filed as `l1-shared`, see Ownership correction)** in clean-room,
zero-external-crate (`std`-only) `#![forbid(unsafe_code)]` Rust compiled deterministically with
`rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=1`.

All 124 FDEs derive from the niche-packed 32-byte two-representation `L1Map<K, V>`
(`Small(VecDeque<(K, V)>)` / `Large(BTreeMap<K, V>)`) across 9 `(K, V)` entry strides
(`16, 21, 22, 24, 32, 33, 48, 56, 72` bytes):

| Operation | Entry Stride (B) | FDE Size (B) | Matched FDEs | Total Bytes | Surviving Relocs / FDE |
| --- | ---: | ---: | ---: | ---: | ---: |
| `PartialEq::eq` | 16 | 399 | 7 | 2,793 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 21 | 425 | 3 | 1,275 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 22 | 442 | 3 | 1,326 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 24 | 407 | 9 | 3,663 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 32 | 399 | 28 | 11,172 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 33 | 436 | 3 | 1,308 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 48 | 425 | 12 | 5,100 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 56 | 401 | 6 | 2,406 | 1 (`Iterator::eq_by`) |
| `PartialEq::eq` | 72 | 407 | 6 | 2,442 | 1 (`Iterator::eq_by`) |
| `Ord::cmp` | 16 | 410 | 3 | 1,230 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 21 | 439 | 3 | 1,317 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 32 | 410 | 20 | 8,200 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 33 | 451 | 3 | 1,353 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 48 | 439 | 12 | 5,268 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 56 | 414 | 3 | 1,242 | 1 (`Iterator::cmp_by`) |
| `Ord::cmp` | 72 | 420 | 3 | 1,260 | 1 (`Iterator::cmp_by`) |
| **Total** | **9 strides** | **399–451** | **124 (`77 eq + 47 cmp`)** | **51,355** | **124 (`50,943 / 51,355 B = 99.20%` raw-equal, `0` non-reloc diffs)** |

Every FDE has **0 non-relocation byte differences** and exactly **1 surviving 4-byte `PLT32`
relocation** (`Iterator::eq_by` or `Iterator::cmp_by`), honestly preserved without `.text` peeking.

## Reproduce

```sh
python3 -B research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2/verify.py --double-build --rust-tests --stage-check
python3 -O -B -m unittest -v tests/test_l1_shared_i3914_map_eq_and_cmp_wave2_115.py
(cd research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2 && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: See `offline.log` for ThinLTO double-build determinism, Rust layout & behavioral
unit tests, negative controls (wrong digest, 124/124 +4B shift, 124/124 1-bit flip), staged
component-scoped `byte_progress.load_coverage`, `unittest -O -B`, and `MANIFEST.sha256`.

## Ownership correction (2026-12-18)

The 15 FDEs at 0x4e03180 and 0x4e06180..0x4e08540 were first registered under l1-shared with no caller or type evidence.
RE-001-node115-function-owners (owners.tsv.gz, rule copy) shows each one has the same code and the same call
destinations as a foundation instance in this packet (for example 0x4e03180 = 0x2e34ca0, 0x4e079e0 = 0x2e39880).
Same code with the same destinations is the same L1Map instance emitted twice, so these 15 are foundation's.
The table in verify.py now gives foundation for all 124 rows; bodies.bin is unchanged, records.json changes only in
component and label, and the registry entries keep their ids with component foundation. Window count and bytes are
unchanged; this moves 15 windows (6,183 B) from l1-shared to foundation and credits nothing new.
