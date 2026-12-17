# RE-007 · Node #115 `dex-registry` Slot lifecycle identity (`+2,188 B`)

- **Component / Issue:** `dex-registry` (GitHub Issue #3920)
- **Target binary:** `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level=3`, `overflow-checks=true`, `codegen-units=16`, `lto="thin"`, `tikv-jemallocator 0.6.0`, **0 `crates.io` registry entries** in `probe/Cargo.lock` (empty-`CARGO_HOME` `--offline --locked`).
- **Method:** Static ELF/FDE comparison only; the captured node binary is never executed.

## Result

Four complete, previously-unregistered node #115 `.eh_frame` FDEs (**2,188 B** total: **3 first-party `dex-registry` FDEs / 2,075 B** + **1 directly-called `rust-core` drop-glue FDE / 113 B**; **1,875 B raw-equal**, **336 B relocation**, **0 non-relocation mismatches**) match relocation-qualified against `artifacts/node/115/hl-node`:

| FDE | Bytes | Raw-equal / Reloc B | Attribution | Window ID |
|---|---:|---:|---|---|
| `0x38b3f90..0x38b4546` | 1462 | 1271 / 208 | `dex-registry` | `node115-fp-dexreg-slot-register-38b3f90` |
| `0x38b4550..0x38b46fd` | 429 | 362 / 72 | `dex-registry` | `node115-fp-dexreg-slot-commit-38b4550` |
| `0x38b4bf0..0x38b4ca8` | 184 | 157 / 28 | `dex-registry` | `node115-fp-dexreg-slot-new-38b4bf0` |
| `0x38fbea0..0x38fbf11` | 113 | 85 / 28 | dep `rust-core` | `node115-dep-rust-core-drop-slot-38fbea0` |

## Structural Findings

- `0x38b3f90` (`1,462 B`) was an `unattributed` singleton in `RE-007-node115-dex-registry-owned-inventory` referencing all three `dex_registry` panic `Location`s (`0x6483e20`, `0x648b990`, `0x648b9a8`). Rebuilding it together with its immediate CGU siblings `0x38b4550` (`429 B`, `Slot::commit`) and `0x38b4bf0` (`184 B`, `Slot::new`) establishes the exact `Slot` layout: `struct Slot<'a> { reg: &'a mut Reg<'a>, inner: SlotInner }` where `enum SlotInner { New(Box<NewCh>), Existing(usize) }`, sharing the `0x710`-byte `NewCh` allocation and `0x510`/`0x200` `Ch`/`Pd` strides of `RE-007-node115-dex-registry-slot-apply` (`0x38b4700`).
- `0x38fbea0` (`113 B`, `drop_in_place::<Slot>`) is called directly by `0x38b3f90` at `0x38b4533` and is attributed strictly to `foundation` / `rust-core`.
- (The probe also reproduces already-registered `0x446b170` `373 B` and `0x38fd270` `66 B`, which are intentionally omitted from `records.json` and the registry delta to prevent double counting.)

## Limits

- `probe/support/src/lib.rs` uses layout-equivalent stand-in structs and external callees; internal names are inferred.
- `research/progress.json` is unchanged (`identity` remains `false`).

## Reproduce

```sh
p=research/work-items/RE-007-node115-dex-registry-slot-lifecycle
python3 -B $p/rebuild.py --self-test
python3 -B $p/rebuild.py --verify-only --self-test
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_dex_registry_slot_lifecycle_115 -v
```
