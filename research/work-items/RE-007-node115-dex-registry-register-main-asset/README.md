# RE-007 · node #115 dex-registry: register an asset on the main clearinghouse and commit the slot

- Component / issue: `dex-registry` (#3920)
- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (static comparison only; the node is never run)
- Toolchain: rustc 1.95.0, cargo release, opt-level 3, overflow checks on, codegen-units 16, ThinLTO, `CARGO_INCREMENTAL=0`; no crates.io dependencies

## Result

Three previously uncompared `.eh_frame` FDEs match outside their relocation fields (`verify.py` output in `offline.log`):

| FDE | Bytes | Raw equal / relocation B | Window id |
|---|---:|---:|---|
| `0x55a9d60..0x55a9f48` | 488 | 482 / 8 | `node115-fp-dexreg-register-main-asset-st2-55a9d60` |
| `0x55a9f50..0x55aa138` | 488 | 482 / 8 | `node115-fp-dexreg-register-main-asset-st1-55a9f50` |
| `0x2c46080..0x2c46268` | 488 | 480 / 8 | `node115-fp-dexreg-register-main-asset-st1-2c46080` |

1,464 B in total, 1,444 B raw equal, 24 B in relocation fields, 0 non-relocation differences. For every byte outside a relocation field, `verify.py` flips it and checks that the comparison then fails.

## What the functions do (observations)

Each function takes `(&mut State, RegArg)` and returns `Result<(), L1Error>` (112-byte error, Ok niche `0x1a2`).
It copies a 12-byte value from state `+0x60` and two flag bytes, builds `Reg { pds, chs }` and a `Slot` with `SlotInner::Existing(0)`, which is the main clearinghouse. It then calls `Slot::register_asset(&ctx, arg, true, &meta)` and `Slot::commit()`, and it returns `Ok(())` or the first error.
Both calls go through GOT slots `0x64e7c38` and `0x64e7c48`. Their `.rela.dyn` values are `0x38b3f90` (1,462 B) and `0x38b4550` (429 B), which RE-007-node115-dex-registry-slot-lifecycle already registers as `Slot::register_asset` and `Slot::commit`. That is why the probe puts those two in a separate `l1` crate: a call into another crate is emitted through the GOT.

The two state layouts are the same ones the clearinghouses-wave2 packet uses:

| Copy | `chs` | `pds` | flag at `Meta +1` | flag at `Meta +0` |
|---|---|---|---|---|
| St (0x55a9f50, 0x2c46080) | `+0x7c0` | `+0x3ac0` | `+0xb9a` | `+0x42ae` |
| St2 (0x55a9d60) | `+0x1330` | `+0x4630` | `+0x170a` | `+0x4e1e` |

## Source shape that decides the bytes (inferences backed by controls)

- The copied context is 12 bytes with 4-byte alignment (`[u32; 2]` + `u32` here). With `--cfg ctx_u64` (`u64` + `u32`, 16 bytes), x86 frame-object ordering places the copy above the error temporary, and none of the three windows qualify.
- `Meta` is declared `{ b: u8, a: bool }` and built in that order. The bool carries the niche, so rustc moves it to offset 0, and the target stores `+1` before `+0`. With `--cfg meta_u8` (two plain bytes) the two stores swap, and none of the three windows qualify.

## Limits and unknowns

- Names (`Ctx`, `Meta`, `RegArg`, `St`, `St2`, the flag fields) are stand-ins. The field contents of the 12-byte context and the meaning of the two flags are not identified.
- The `l1` crate bodies of `register_asset` and `commit` are stand-ins. Only their signatures and the cross-crate call shape matter for these windows, and those two functions are not credited here.
- The relocation fields are compared through the probe relocation list. The decoded GOT targets in `records.json` (`operands`) are read from #115, not linked.
- `research/progress.json` is unchanged.

## Reproduce

```sh
p=research/work-items/RE-007-node115-dex-registry-register-main-asset
(cd $p && python3 verify.py)            # committed bodies and relocation lists
(cd $p && python3 verify.py --rebuild)  # recompile the probe and both controls; require identical bodies
python3 tools/run_tests.py --only tests/test_dexreg_register_main_asset_115.py
```
