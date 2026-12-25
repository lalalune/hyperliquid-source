# RE-007 #3916 · Outcome name template expander and name length check (0x4491460, 0x4491be0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. The captured program was never run.

- Component: `exchange` (moved from risk on 2026-12-22). Both functions were on the risk-p02 part list; their callers reach
  only the outcome-deploy handlers of `l1/src/exchange/impl_outcome_deploy.rs` (see `check_slot_chains()` in RE-001-node115-function-owners/risk_moves.py).
- Claim: two complete .eh_frame FDEs compare relocation-qualified with one Rust 1.95.0 build of [src/](src):
  - `0x4491460..0x44917d5` (885 B) matches `outcome::expand`: 817/885 raw, 817/817 outside 17 relocation fields.
  - `0x4491be0..0x4491d4b` (363 B) matches `outcome::validate_names`: 315/363 raw, 315/315 outside 12 relocation fields.
  Every relocation destination is checked in the target (table below). Two new windows, no mismatch.
- Relocation fields are left unplaced in the object and masked; their destinations are checked, not copied.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, GNU c++filt and Rust 1.95.0:

```sh
d=research/work-items/RE-007-i3916-outcome-name-templates
python3 -B "$d/verify.py"
python3 tests/test_outcome_name_templates_115.py
sha256sum -c "$d/MANIFEST.sha256"
```

`verify.py` builds the crate twice from empty Cargo homes (opt-level 3, overflow checks, ThinLTO, 16 codegen units,
vendored tikv-jemallocator 0.6.0, v0 symbols, saved objects), requires both builds to be identical, compares both
functions and rejects eight or nine corruptions of each. `--write` refreshes `body.bin` (`expand` first) and
`records.json`. [offline.log](offline.log) is the raw output of a plain run, captured with
`python3 -Bu "$d/verify.py" > offline.log 2>&1; echo "rc=$?" >> offline.log` (cargo output is suppressed by the script).

## Relocation destinations

| Source symbol | expand offsets | validate_names offsets | node #115 destination (checked) |
| --- | --- | --- | --- |
| `alloc::raw_vec::handle_error` | 29, 72 | - | GOT 64df498 -> RELATIVE 141e264 (FDE start) |
| `_rjem_malloc` | 53 | - | GOT 64df480 -> RELATIVE 6355830 (FDE start) |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | 123, 513, 561, 740, 789, 835 | - | direct call to FDE 43bd910..43bd99e |
| `memcpy` | 160, 296, 673 | - | GOT 64df508 -> GLOB_DAT memcpy |
| `<core::str::pattern::CharSearcher as core::str::pattern::Searcher>::next_match` | 233, 369 | - | direct call to FDE 43cd290..43cd582 |
| `<outcome_names::m::Map>::get` | 403 | - | direct call to FDE 3cc63e0..3cc653e |
| `_rjem_sdallocx` | 873 | 153, 212, 289, 320, 351 | GOT 64df4a0 -> RELATIVE 635de30 (FDE start) |
| `_Unwind_Resume` | 881 | 359 | PLT stub 63f0a50 -> GOT 64ee178 JUMP_SLOT _Unwind_Resume |
| `outcome_names::outcome::expand` | - | 53, 89, 182, 231 | direct call to FDE 4491460..44917d5 |
| `string literal` | - | 109 | bytes 'name too long' at 7d26d2 equal |
| `string literal` | - | 251 | bytes 'side name too long' at 7d26c0 equal |

## What the bodies do

`expand(s, vars) -> String` (0x4491460) substitutes `{key}` placeholders from a string map:

1. `String::with_capacity(s.len())`, then `while let Some((before, after)) = rest.split_once('{')`.
   Both `split_once` calls go through the out-of-line `CharSearcher::next_match` (0x43cd290); the searcher is built
   on the stack with the needle `0x7b` / `0x7d` and `utf8_size` 1.
2. Push `before`. If `after` has no `}`, push `{` and `after` and return (a separate tail in the target).
3. Otherwise look the key up (direct call to 0x3cc63e0, the foundation L1Map borrowed-key lookup, rdi = map,
   rsi/rdx = key). Found: push the value String (`[rax + 8]`, `[rax + 0x10]`) and continue after `}`.
   Missing: push `{` and continue right after the `{`.
4. Push the remaining tail.

`validate_names(kind, name, vars) -> Result<(), RiskError>` (0x4491be0) takes a three-variant kind passed as a
(tag, pointer) pair. Tag 0 carries a pointer to two Strings (side names), tags 1 and 2 are unit.

- The name limit is 70 bytes for tags 0 and 1 and 25 for tag 2. The expanded name longer than that gives
  error tag `0x191` with `&'static str` "name too long"; `Ok(())` is the niche tag `0x1a2`.
- For tag 0 each expanded side name must be at most 10 bytes, else "side name too long".
- The expanded name stays alive until the end (one shared drop); each side String is dropped after the result is
  written. The target calls `expand` four times: once per kind path for the name (LLVM threads the tag test) and once
  per side.

The only direct caller is 0x448e999 in FDE 0x448e890..0x448ec09, which reads an outcome template (strings
"invalid template ids", "template is not a standalone ...") and passes `Kind::Outcome(&template + 0x50)`.

## Source choices that the bytes decide

Byte counts in this section and the next come from development probes of earlier harness states. They are
not reproduced by verify.py or recorded in offline.log; they only show that the alternatives did not match.

- `let side = expand(side, vars); if side.len() > 10 { return Err(..) }`. With the temporary in the `if`
  condition the side String is dropped before the error is written, both errors share one store and the body is 356 B.
- The limit is a three-arm `match` before the single `let name = expand(..)`. `Other => 25, _ => 70` gives one
  `expand` call and 345 B; separate arms with their own `expand` give 424 B.
- The missing-`}` case returns from inside the loop; `break` merges it with the final tail (756 B).

## Build conditions (scaffolding, not claimed)

These items exist only so that the harness reproduces the node's codegen-unit situation; they are not node code:

- `keep_find` / `keep_split` (other `char` searches in the same unit) keep `CharSearcher::next_match` out of line.
  Without them it is inlined and `expand` is 1538 B.
- `expand` must not share a codegen unit with `RawVecInner::try_allocate_in`; only then is the allocation inlined
  after the ThinLTO import with its branch weights (`jne` after `malloc`, 885 B). In the same unit it is 830 B or
  762 B. `fill_root` and `fill_outcome` (large `format!` matches) keep the root, `m` and `outcome` modules above
  rustc's minimum unit size so that they are not merged.
- `keep_words` calls `Vec<u64>::reserve`, so `do_reserve_and_handle` is not specialized to element size 1
  (the target passes `ecx = 1, r8d = 1`).
- `validate_names` must be internal to its unit (`check_names` calls it there); called from `main` in another unit it
  returns the result pointer in `rax` and is 357 B.
- `m::Map` is a `BTreeMap<String, String>` stand-in for the node's L1Map with an out-of-line `get` (`black_box(self)`
  keeps the map passed by pointer). Only its call site is compared; the destination 0x3cc63e0 is checked.
