# Folder step of the parallel pass that flags users by their margin health (0x3876b80)

- Component: exchange. Part of #3919. Its direct callers are two rayon bridge helpers, 0x3ebf010 (call at 0x3ebf0b0) and 0x3ec10b0 (call at 0x3ec1150).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses.
- No gate is requested.

**Result.** The complete function 0x3876b80..0x3876d39 (441 bytes) equals the function that unmodified rustc 1.95.0 emits for `harness/`: same length, 417 bytes equal without masking, every other byte inside one of 6 relocation fields. The unwind program and the exception table are equal.

## Observed

- The arguments are a folder of 32 bytes (a Vec and the reference of a closure with two captured references) and one pair: a 20-byte address and a map value.
- The closure calls 0x369d2c0 with the map value, the first captured reference plus 0x58, and the second captured reference. The answer is a one-byte error or five numbers `x, z, y, t1, t2`.
- Class of the numbers: `x > t2` gives 0, `x > t1` gives 1, `x > y` gives 2, else 3. The class is computed before the address is looked at.
- An address of twenty bytes 0xbb (0x79d390) gives no row. Classes 2 and 3 give no row. Class 0 gives `false`, class 1 gives `x >= 1_000_000`. An error gives a row with the error.
- Rows have 22 bytes: the address and the two-byte result. Without a row the folder is handed on unchanged.

## Inferred

- The function is `FilterMapFolder::consume` of rayon 1.10.0 over `ListVecFolder`: a `par_iter().filter_map(..).collect()`. All names of the harness are ours.
- The error type has a part whose release is an empty function of another crate. Without it the release of the Vec is expanded before linking, and the two cleanup paths share the load of the pointer (460 or 468 bytes at 1, 2, 3, 4, 5, 6 and 8 units, never 441).
- The address constant is a static of the same crate in another codegen unit, not a constant: a constant is folded into aligned vector constants.

## Operands

| Symbol | Node address | Compiled counterpart |
| --- | --- | --- |
| `margin::summary` | 0x369d2c0 | **stand-in**: signature, position and use of the answer agree, the body does not (it is not reconstructed here) |
| `LIQUIDATOR` | 0x79d390 | the same 20 bytes |
| `RawVec::grow_one` for rows of 22 bytes | 0x43bc9f0 | equal outside its 2 fields (100 bytes) |
| `_rjem_sdallocx`, `_Unwind_Resume` | 0x635de30, 0x63f0a50 | same symbol by name; bodies not compared here |

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-exchange-parallel-user-flags/verify.py --rebuild --check
python3 -B tools/run_tests.py --only tests/test_exchange_parallel_user_flags_115.py
```

Build: workspace `harness/`, final crate `top`, 4 codegen units for every crate (6 and 8 give the same body; 2, 3, 5 and 16 do not), opt-level 3, thin LTO, overflow checks. rayon, tikv-jemallocator and their dependencies come from the vendored copies that `harness/Cargo.toml` names; they are published crates under their own licences. `keep_objects.sh` stands for the linker; nothing is linked. [offline.log](offline.log) is the output of the first command.
