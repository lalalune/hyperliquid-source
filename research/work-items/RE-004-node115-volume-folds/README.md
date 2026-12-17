# RE-004 · Four user-volume folds · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `ce967b3888a39d106d66684a1232fe11b93157b3` plus the preceding
cached-state and credit changes. Static inspection only.

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) for Linux x86-64, Python 3.12.3, Rust 1.95.0 and LLVM 22.1.2. The crate tests exercise empty, missing and present rows, independent spot overflows and simultaneous perp overflows in both layouts.
- Proof of change: Four FDEs match their full Rust symbols outside 24 relocations per pair-returning fold and 26 per seeded fold. [Records](records.json) preserve target bytes, all displacements, symbols, hashes, raw differences, dynamic slot bindings and diagnostic coordinates. [Compiled bodies](rebuilt.hex) are unchanged ET_REL extracts.
- Runtime logs: [Two identical builds and 2,456 rejected one-bit changes](validation.txt), including all 400 relocation bytes. The verification checks linked destinations independently of the instruction comparison.

| ELF VA interval | FDE VA | Direct call example | List pointer / length | Raw equal | Outside relocations |
|---|---|---|---|---:|---:|
| 0x2a8ae60..0x2a8b095 | 0xd7b4d0 | 0x294bd18 | +0x7c8 / +0x7d0 | 469/565 | 469/469 |
| 0x2a8b0a0..0x2a8b2d5 | 0xd7b520 | 0x2b919dd | +0x1338 / +0x1340 | 469/565 | 469/469 |
| 0x56195a0..0x5619837 | 0xf88258 | 0x5ab8123 | +0x1338 / +0x1340 | 583/663 | 559/559 |
| 0x561dba0..0x561de37 | 0xf886e8 | 0x5ab7fb3 | +0x7c8 / +0x7d0 | 583/663 | 559/559 |

The first two FDEs end eleven bytes before the following aligned entry. The 576-byte
spacing used in earlier notes includes the gap. The different list offsets
are ordinary instructions and compared exactly. Each iteration advances
0x510 bytes and calls 0x4716be0 with map +0x60 and a local key copy. The
final spot call 0x4716cc0 uses +0x3f0 and either the input key or a second local copy. The paired loads
are +0x50/+0x58 and +0x40/+0x48 respectively.

The overflow calls through 0x64e4ea8 resolve to 0x4524e40. Both loop
carries share the impl_ntl.rs Location at 0x6493948. The first final carry
uses scaled_vlm.rs at 0x6492e68 and the second uses raw_vlm.rs at 0x6483fe0.
This identifies the return order as scaled then raw. Modeling a shared
notional addition site also resolved the register allocation difference
in the earlier 566-byte candidate. See the [earlier lane evidence](../RE-004-node115-vlm-accounting/README.md).

The seeded folds load the maps through a captured reference and retain a
second copy of the key for spot. At 0x5619760 the comparison still leads
to the raw overflow diagnostic even though that sum is discarded. The
addition at 0x5619771 combines the scaled lane with the incoming seed.
Its carry reports via 0x64aa3c8 (impl_ntl.rs, line 682, column 1) and
saturates to u64::MAX. Neither seeded fold compares a volume threshold.
Tests cover no matching row, a raw-only overflow, an exact maximum and
one past the maximum with a nonzero seed.

The lazy defaults at 0x64fda80 and 0x64fd958 are checked even on hits.
The 32-bit tests at +120 and +80 select the initialization paths. Both
use std/sync/once.rs at 219:20 and the slot at 0x64df9f0. The comparison
masks only four-byte PC32, PLT32 and GOTPCREL fields from .rela.text.
The two flag loads per default have addends +116 and +76 respectively.
Other fields have addend −4. No relaxation or branch normalization.

## Reproduction and limits

From the repository root with GNU objdump 2.42:

```sh
make fde-index
objdump -d -Mintel --start-address=0x2a8ae60 --stop-address=0x2a8b2d5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x56195a0 --stop-address=0x5619837 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x561dba0 --stop-address=0x561de37 artifacts/node/115/hl-node
python3 research/work-items/RE-004-node115-volume-folds/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml -- --test-threads=1
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fees_closure_115
(cd research/work-items/RE-004-node115-volume-folds && sha256sum -c MANIFEST.sha256)
```

The verifier builds [volume_fold.rs](../../../src/node115-fees/src/volume_fold.rs)
with `rustc +1.95.0 --crate-type=lib --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=on`.
Unaccessed enclosing fields are opaque. Four-byte perp and two-byte seeded spot
key alignments are build assumptions. The local HashMap lookups, lazy initializers, vtables and
stderr reporting are outside the identity claim. Neither whole-component
coverage nor full ELF equivalence follows.
