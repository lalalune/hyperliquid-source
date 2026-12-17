# RE-007 · Node #115 `dex-registry` zipped `(perp_dexes, clearinghouses)` user-state scan (2 × 384 B)

- **Issue / component**: #3920, `dex-registry` (`l1/src/dex_registry/dex_registry.rs`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1`; `ext.rs` compiled as an `rlib`, `main.rs` as `--crate-type=bin --emit=obj`. `#![forbid(unsafe_code)]`, no crates.io dependencies, no byte transplantation.

## Bounded question

Can independently authored Rust reproduce the two `dex-registry` closure FDEs that the closure packet (`RE-007-node115-dex-registry-closure`) lists against `Location` `0x648b978` (`l1/src/dex_registry/dex_registry.rs:37:48`) and that no registered window covered: `0x2c774c0..0x2c77640` and `0x560f890..0x560fa10`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x2c774c0..0x2c77640` | 384 | 338 | 48 (12 slots) | 0 |
| `0x560f890..0x560fa10` | 384 | 348 | 48 (12 slots) | 0 |

Both are relocation-qualified from one source function (`dexreg_user_state_scan`). The two FDEs are two monomorphizations: they share the clearinghouse lookup callee and differ in the perp-DEX and third-map callees. Masked slots are call targets, the GOT slots, the `LazyLock` value and `Once` word, the `Once::call` closure vtable and the two `Location` constants. Masked bytes are not proven equal.

## Observations (binary)

1. **Environment**: `rdi` points at five captured pointers. `+0x00` is a `Vec<Clearinghouse>` (stride `0x510`, field `+0x60` passed to the lookup). `+0x08` is a `Vec<PerpDex>` (stride `0x200`, field `+0x188`). `+0x10` is passed directly as `self` to a third lookup. `+0x18` is the 20-byte user (copied with `movups` + 4-byte `mov` before each call). `+0x20` is a record whose `+0x20` word decides the final result.
2. **Length check**: `perp_dexes.len != clearinghouses.len` calls GOT `0x64e4ea8` (resolves to `0x4524e40`) with `edi = 5` and `rsi = &Location(dex_registry.rs:37:48)`. Execution then continues. Both lengths are reloaded after the call and the loop runs `min(len)` times. `0x4524e40` takes a write lock on a global (`lock cmpxchg 0 to 8` at `0x64fdb00`) and records `(kind, file, line)`. It is a non-diverging soft-assert recorder, not a panic.
3. **Loop body, per slot**: `0x4716be0(&ch+0x60, &user_copy)` returns `Option<&T>`. `None` is replaced by a `LazyLock` default at `0x64fda80`, whose `Once` state is at `+0x78` (futex `COMPLETE == 0`). The slow path calls GOT `0x64df9f0` (resolves to `0x5c87d50`, `std` `Once::call`, `ignore_poison = 1`, `Location` `library/std/src/sync/once.rs:219:20`). The default is forced eagerly, before the `None` test. A non-zero `T+0x20` returns `true`. Then `perp_dex+0x188` lookup (`0x2d357d0` / `0x5a1d500`) returning `Some` gives `true`.
4. **After the loop**: the third lookup (`0x2d35520` / `0x5a1d230`) returning `Some` gives `true`. Otherwise the function returns `capture4->field_20 != 0`.
5. **Callers**: `0x2c774c0` has two direct calls (`0x2c7718f`, `0x2c771bf`) from one caller that builds the environment on its stack. When the closure returns `true`, the caller stores L1 error discriminant `0x182` or `0x183` respectively. `0x560f890` is called from `0x560e7d0`, `0x560e806`, `0x560f550` and `0x560f586`. No absolute (`R_X86_64_RELATIVE`) references to either entry were found.

## Inferences (codegen-constrained, not proven source text)

- **Unique borrows**: the clearinghouse and perp-DEX vectors are reached through unique (`&mut`) borrows. With shared `&Vec`, MIR GVN reuses the lengths across the soft-assert call and the reload disappears.
- **Counted iterator adaptor**: the scan uses a counted adaptor (`Iterator::position` reproduces the rotated `test/je` + `dec/jne` loop). `for`, `any`, `find`, `filter().next()`, `try_for_each` and `map().any()` leave the loop unrotated (the latch is an exit) and do not match.
- **Inlined helper**: the clearinghouse lookup sits in an inlined helper taking the user by value (`user_state(&self, user) -> &UserState`, returning `get(user).unwrap_or(&DEFAULT)`). Its parameter keeps the copy slot live across the `LazyLock` force, which yields the unmerged `0x38` frame seen in the target. Calling the lookup and `unwrap_or` directly merges the slots (`0x28` frame, 380 B).
- **By-value user**: the lookup callees take the user by value (passed indirectly, so it is copied before every call). By-reference variants change register allocation.
- **Caller semantics**: the caller writes error `0x182`/`0x183` when the closure returns `true`, which suggests a precondition that the user holds no registry state. The action and error names are not established.

## Unknowns

- Meaning of `UserState+0x20`, the third map at capture `+0x10`, and the tail record at capture `+0x20`.
- Identity of soft-assert kind `5`.
- Names of the callee maps (`0x4716be0`, `0x2d357d0`, `0x5a1d500`, `0x2d35520`, `0x5a1d230`), whose bodies are not matched here.
- `UserState` size `0x78` is inferred from the `Once` offset only.

## Negative results (kept)

| Variant | Size | Outcome |
| --- | ---: | --- |
| Shared `&Vec` captures | 311 / 365 B | No length reload |
| Local `OnceLock::get_or_init` | 311 B | Out-of-line `initialize` |
| `any` / `for` / `find` / `filter().next()` / `try_for_each` | 379 to 381 B | Unrotated loop |
| ThinLTO / fat LTO | n/a | Reporter call becomes direct |
| `codegen-units=16` | 454 B | Not matching |
| By-ref lookup keys | 338 to 375 B | Not matching |

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-user-state-scan/rebuild.py --self-test
python3 -m unittest tests.test_dex_registry_user_state_scan_115 -v
cd research/work-items/RE-007-node115-dex-registry-user-state-scan && sha256sum -c MANIFEST.sha256
```

`rebuild.py --write` recompiles and rewrites `bodies.bin` and `records.json`. The default mode live-compiles and checks for drift. `--verify-only` checks only the committed bodies. Six corruption controls (binary digest, FDE bound, overlap, non-relocation bit flips in both windows, shifted relocation mask) must all be rejected.

## Gate status

Partial identity evidence only. This adds 2 FDEs / 768 B to the `dex-registry` registered windows. The `identity` gate stays `false`: the full-scope denominator (393 closure FDEs, mostly large inlined `l1` callers) is still mostly unmatched, and callee, data, vtable, relocation-target and unwind closure are not established here.

## Next step

Match the callee `0x4716be0` (clearinghouse user-state lookup) and the remaining small unmatched closure FDEs in size order (`0x2a88a20`, 202 B; `0x434fae0`, 329 B).
