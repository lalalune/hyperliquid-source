# RE-007-i3916-outcome-duplicate-check-3c0a790

Clean-room MIT `#![forbid(unsafe_code)]` reconstruction and 14/15 zero-peeking relocation
placement of Linux x86-64 **hl-node #115** `risk` FDE `0x3c0a790..0x3c0ab23` (**915 B**,
Refs `#3916`).

## Target Authority

- **Artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level = 3`, `overflow-checks = true`, `codegen-units = 12`, `lto = "thin"`, 100% repo-vendored `indexmap = 2.10.0`, `hashbrown = 0.15.4`, `equivalent = 1.0.2`)

## Reconstructed Semantics & Binary Grounding

- **FDE:** `0x3c0a790..0x3c0ab23` (`915 B`, complete `.eh_frame` FDE, sibling to `0x3c098e0` `check_new_question` in the outcome/question registry).
- **Behavior:**
  1. Binds `(name, description)` slices from the candidate `OutcomeSpec` (`+0x08`/`+0x10`, `+0x20`/`+0x28`) and `&self.outcomes` (`+0x90`, 16-byte-aligned `0x90 B` `Outcome` -> `0xa0 B` `Bucket<u64, Outcome>` with `name` at `+0x40` and `description` at `+0x58`).
  2. Collects `self.outcomes.keys().copied()` into `BTreeSet<u64>` (`0x451ede0`), iterates via `btree::map::Iter::next` (`0x37c4aa0`), skips any outcome present in `self.standalone` (`+0x48`, `0x47172c0` + `0x3ed2180`), and checks `self.outcomes.get(&id)` (`0x47172c0` + `0x3ed2280`) for matching `name` and `description` via `bcmp@GOT` (`0x64df9f8`).
  3. On a match, returns `Err(RiskError::Static("duplicate standalone outcome"))` (tag `0x191`, 28-byte unique `.rodata` string at `0x7bb471`); otherwise returns `Ok(())` (tag `0x1a2`), draining the `BTreeSet` via inlined `BTreeMap::drop` (`IntoIter::dying_next` `0x390d330`) on normal exit and calling `BTreeMap::drop` (`0x392e0b0`) + `_Unwind_Resume@plt` (`0x63f0a50`) on unwind.

## Zero-Peeking Placement Summary

**14 / 15** relocations are resolved **strictly before reading any byte of target `risk` `.text`** (`target_text_reads_during_prediction = 0`), yielding **`911 / 915 B` (`99.56%`) raw-equal** with **`0` non-relocation diffs** and only `1` CGU-local panic `Location` (`offset 0x35e`, `width: 4`, `kind: 2`) honestly retained in `relocations`:

| Role | Count | Kind | Resolved Target VA | Zero-Peeking Source |
| --- | ---: | --- | --- | --- |
| `BTreeSet::from_iter` | 1 | `PLT32` (4) | `0x451ede0` | Registered `foundation` window `node115-coll-w12-451ede0` |
| `btree::map::Iter::next` | 1 | `PLT32` (4) | `0x37c4aa0` | Registered `foundation` window `node115-rsc-37c4aa0` |
| `IndexMap::hash` | 2 | `PLT32` (4) | `0x47172c0` | Registered `foundation` window `node115-w3-thinlto-vendored-crates-47172c0` |
| `IndexMapCore::get_index_of` (`standalone`) | 1 | `PLT32` (4) | `0x3ed2180` | Registered `foundation` window `node115-w4-thinlto-vendored-crates-3ed2180` |
| `IndexMapCore::get_index_of` (`outcomes`) | 1 | `PLT32` (4) | `0x3ed2280` | Registered `foundation` window `node115-w20-vendored-deps-3ed2280` |
| `bcmp` | 2 | `GOTPCREL` (9) | `0x64df9f8` | Pure ELF `.rela.dyn` `R_X86_64_GLOB_DAT` |
| `"duplicate standalone outcome"` | 1 | `PC32` (2) | `0x7bb471` | Unique `.rodata` match (`28 B`) |
| `IntoIter::dying_next` | 1 | `PLT32` (4) | `0x390d330` | Registered `foundation` window `node115-w20-sysroot-mono-390d330` |
| `panic_bounds_check` | 1 | `GOTPCREL` (9) | `0x64df620` | Unique `.got` `R_X86_64_RELATIVE` -> `node115-std-1680cbf` (`0x1680cbf`) |
| `BTreeMap::drop` | 1 | `PLT32` (4) | `0x392e0b0` | Registered `foundation` window `node115-coll-w12-392e0b0` |
| `_Unwind_Resume` | 1 | `PLT32` (4) | `0x63f0a50` | Pure ELF `.rela.plt` / `.plt` |
| `panic_in_cleanup` | 1 | `GOTPCREL` (9) | `0x64df4c0` | Unique `.got` `R_X86_64_RELATIVE` -> `node115-std-1680cab` (`0x1680cab`) |
| Panic `Location` (`0x35e`) | 1 | `PC32` (2) | *(surviving)* | Honestly retained in `relocations` (`width: 4`, `kind: 2`, `addend: -4`) |

## Verification & Controls

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-007-i3916-outcome-duplicate-check-3c0a790/verify.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_risk_i3916_outcome_duplicate_check_3c0a790_115.py
```
