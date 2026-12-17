# RE-010 #3924 · Node #115 `action-dispatch` Admission-Key Builders Wave 1 (`+23` FDEs / `+2,812 B`)

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All verification is static and offline; the captured node binary is never executed.

## Scope

Independently reconstructs **23 previously uncompared, zero-overlap first-party
`action-dispatch` (`#3924`) FDEs (`+2,812 B`)** in clean-room `#![forbid(unsafe_code)]`
Rust with zero external crates (`std` only), compiled deterministically under pinned
`rustc 1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1`.

All 23 FDEs are verified via direct `call` edges from the 92-entry `action-dispatch`
admission key selectors (`0x2bdb5b0`, `0x4e0fd10`, `0x4e10080`):

| Family | Size (B) | FDEs | Total B | Caller Selector(s) | Semantics |
| --- | ---: | ---: | ---: | --- | --- |
| `outcome_insert` | 109 | 3 | 327 | `0x4e0fd10`/`0x4e10080` | `BTreeSet::new()` + outlined `insert(AdmissionKey::Outcome)` |
| `dex0_insert` | 118 | 12 | 1,416 | `0x2bdb5b0` (4), `0x4e0fd10`/`0x4e10080` (8) | `BTreeSet::new()` + outlined `insert(AdmissionKey::Dex(0))` |
| `outcome_insert_entry` | 128 | 3 | 384 | `0x2bdb5b0` | `BTreeMap::entry(AdmissionKey::Outcome).insert_entry(())` |
| `dex0_insert_entry` | 137 | 5 | 685 | `0x2bdb5b0` | `BTreeMap::entry(AdmissionKey::Dex(0)).insert_entry(())` |
| **Total** | | **23** | **2,812** | | **0 non-relocation mismatches (`relocation_qualified: true`)** |

## Zero-Peeking Relocation Placement

Each FDE has 4 32-bit relocations (`92` total):
- **46/92 placed zero-peeking from ELF dynamic tables:** `_Unwind_Resume@plt` (`0x63f0a50`,
  resolved uniquely from `.dynsym` + `.rela.plt` + `.plt`) and `core::panicking::panic_in_cleanup@got`
  (`0x64df4c0`, resolved uniquely from `.rela.dyn` pointing to `0x1680cab`).
- **46/92 honestly retained as surviving relocations:** internal `BTreeMap::insert` /
  `VacantEntry::insert_entry` and `BTreeMap::drop` calls.
- Resulting byte coverage: **2,638 / 2,812 B (93.81%) raw-equal** (**2,628 / 2,628 B**
  non-relocation equal), **0 non-relocation mismatches**, **100% deterministic across
  independent double builds**.

## Reproduce

```sh
python3 research/work-items/RE-010-i3924-action-dispatch-admission-keys-wave1/verify.py --double-build --rust-tests --stage-check
python3 -O -m unittest -v tests/test_action_dispatch_i3924_admission_keys_wave1_115.py
(cd research/work-items/RE-010-i3924-action-dispatch-admission-keys-wave1 && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: See `offline.log` for double-build determinism, Rust unit tests, negative
controls (23/23 +4B start shift, 46/46 +8B reloc shift, 23/23 1-bit flip, wrong digest),
staged `byte_progress.load_coverage`, `unittest -O`, and `MANIFEST.sha256` verification.
