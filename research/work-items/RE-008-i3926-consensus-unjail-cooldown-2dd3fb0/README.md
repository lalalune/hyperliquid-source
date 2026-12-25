# RE-008: Consensus Validator Unjail-Cooldown Filter Closure (`0x2dd3fb0`, `#3926`)

## Target

- **Binary:** Linux x86-64 Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Component / Issue:** `consensus` (`#3926`)
- **Complete `.eh_frame` FDE:** `0x2dd3fb0..0x2dd4310` (**`864 B`**)
- **Window ID:** `node115-fp-i3926-consensus-unjail-cooldown-2dd3fb0`

## Established Semantics

Clean-room `#![forbid(unsafe_code)]` Rust 1.95.0 (`edition = "2024"`, ThinLTO) reconstruction of the
validator unjail-cooldown filter closure (`&dyn Fn(&[u8; 20]) -> bool`):

1. If `state.active` (`Option<Vec<_>>` at `+0x00`) is `None`, returns `true`.
2. If `state.jailed` (`BTreeSet<[u8; 20]>` at `+0x98`) contains the validator address, returns `false`.
3. Looks up the validator in `state.unjail_times` (`Option<L1Map<[u8; 20], Sample>>` at `+0x30`, where
   `L1Map` is the cross-crate hybrid `Small(VecDeque)` / `Large(BTreeMap)` map from `base`). If `None`
   or absent, returns `true`.
4. Otherwise adds `900.0` seconds (15 minutes, `.rodata` `0x459a70`) to the recorded `Sample` timestamp
   via `duration_from_seconds` (`0x15ed960`), `NaiveTime::overflowing_add_signed` (`0x162a9a0`), and
   `NaiveDate::checked_add_days` (`0x16290d0`), saturating to `NaiveDateTime::MAX` (`0x4679d0`), and
   returns `t + 900.0 <= *now`.

## Verification Summary

- **Compiled extent:** `864 / 864 B` (`100.00%`)
- **Relocations:** `10` (`40` masked bytes)
- **Non-relocation byte differences:** **`0`** (`824 / 864 B = 95.37%` raw-equal unlinked)
- **`bodies.bin` SHA-256:** `e3777590d221e86b8db8f476445b312848cc9e972463b3715ce4b63a38d52286`
- **Target slice SHA-256:** `1f48543895cb519e6c64f5c59b199b85491dc1043899b326f1149501af1f3cb2`
- **Rust unit tests (`cargo +1.95.0 test --lib --offline --locked`):** `3 / 3` PASS (inactive bypass, jailed rejection, `L1Map::Small` & `L1Map::Large` 900s boundary)
- **Determinism:** Bit-identical across fresh `--double-build` with empty `CARGO_HOME`
- **Negative controls (`4 / 4` rejected):** truncation, non-relocation bitflip, relocation omission, and compiled source mutation (`source_control_swap_active_jailed`)

## Reproduce

```bash
python3 -B -O research/work-items/RE-008-i3926-consensus-unjail-cooldown-2dd3fb0/verify.py --check --double-build
python3 -B -O -m unittest tests.test_consensus_i3926_unjail_cooldown_2dd3fb0_115
```
