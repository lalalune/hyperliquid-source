# RE-010 #3924 · Node #115 `action-dispatch` Dex-Name Admission-Key Selectors Wave 2 (`+2` FDEs / `+582 B`)

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All verification is static and offline; the captured node binary is never executed.

## Scope

Independently reconstructs **2 previously uncompared, zero-overlap first-party
`action-dispatch` (`#3924`) FDEs (`+582 B`)** in clean-room `#![forbid(unsafe_code)]`
Rust with zero external crates (`std` only), compiled deterministically under pinned
`rustc 1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1`.

Both FDEs are verified via direct `call` edges from the 92-entry `action-dispatch`
key selectors (`0x4e10080` and `0x4e0fd10`) on the two `Exchange<Aux>` context layouts:

| FDE VA | Size (B) | Context Offset | Caller Selector | Semantics |
| --- | ---: | ---: | --- | --- |
| `0x5349d90..0x5349eb3` | 291 | `0x07c0` | `0x4e10080` | `<= 100` UTF-8 len guard (`0x158`) + dex lookup + singleton `BTreeSet` insert `AdmissionKey::Dex(dex_id)` + `0x70`-byte `DispatchError` propagation |
| `0x5349ec0..0x5349fe3` | 291 | `0x1330` | `0x4e0fd10` | Identical logic on `0x1330`-offset `Exchange<Aux>` layout |
| **Total** | **582** | | | **0 non-relocation mismatches (`relocation_qualified: true`)** |

## Zero-Peeking Relocation Placement

Each FDE has 5 32-bit relocations (`10` total):
- **4/10 placed zero-peeking from ELF dynamic tables:** `_Unwind_Resume@plt` (`0x63f0a50`)
  and `core::panicking::panic_in_cleanup@got` (`0x64df4c0`).
- **6/10 honestly retained as surviving relocations:** `lookup_dex_entry@got`,
  outlined `BTreeSet::insert`, and `drop_in_place<BTreeSet<AdmissionKey>>`.

## Reproduce

```sh
python3 research/work-items/RE-010-i3924-action-dispatch-dex-name-keys-wave2/verify.py --double-build --rust-tests --stage-check
python3 -O -m unittest -v tests/test_action_dispatch_i3924_dex_name_keys_wave2_115.py
(cd research/work-items/RE-010-i3924-action-dispatch-dex-name-keys-wave2 && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: See `offline.log` for double-build determinism, Rust unit tests, negative
controls, staged `byte_progress.load_coverage`, `unittest -O`, and `MANIFEST.sha256`.
