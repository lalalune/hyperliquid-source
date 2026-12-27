# RE-001 #3914: BOLE plain-attempt execute & health-checked apply (`0x2a8bc40`)

Clean-room MIT Rust (`#![forbid(unsafe_code)]`, **zero external crates**, **zero `-C llvm-args`**) byte-for-byte reconstruction of Hyperliquid Linux x86-64 node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) FDE `0x2a8bc40..0x2a8bdf1` (**433 B**, FDE `#35549`, `NO-LSDA`, `bole` / `#3914`).

## Matched Function

| Target VA | Size | Non-reloc bytes | Relocations | Unwind / LSDA | Direct callers |
|---|---:|---:|---:|---|---|
| `0x2a8bc40..0x2a8bdf1` | 433 B | **413 / 413 (100.00%)** | 5 / 5 exact | **57 / 57 B CFI exact**, `NO-LSDA` | 6 sites in `0x2a84990..0x2a84e5a` (x4) & `0x2a88380..0x2a88641` (x2) |

## Behaviour

Given `(ex: &mut Exchange, user: &Address, token: u64, op: BoleOp, amount: Option<u64>, flag1: bool, flag2: bool) -> Result<u64, L1Error>`:

1. Evaluates `spot_available(op, &SpotCtx(&ex.spot, user, &token))` (`0x269b140`), producing `BoleOpWithSpot` (`Borrow | Supply(u64) | Repay(u64) | Withdraw`).
2. Builds `PlainRequest` by value (`time: ex.time` at `ex+0x60`, `address: *user`, `token`, `op: op_with_spot`, `amount`, `skips: Skips { a: flag1, b: flag2 }`, `spot: &ex.spot` at `ex+0x80`, `reserves: &ex.reserves` at `ex+0x6c8`, `user: None`) and invokes `plain_attempt(&ex.bole, req)` (`0x2761fe0`, `&ex.bole` at `ex+0x670`).
3. Propagates `Err(bole_err)` as `Err(L1Error::Bole(bole_err))` (discriminant `0xf1`, error byte at `+2`), returns `Ok(0)` (discriminant `0x1a2`) on `Ok(None)`, or extracts `out = done.amount`, copies `*user` and `done` (271-byte `0x10f` `memcpy` x2), calls `apply_health_checked(ex, &addr, token, op, done, false)` (`0x2a892f0`), maps any `Err(_)` to `L1Error::Bole(BoleErr::E12)` (`0x0c`), and returns `Ok(out)`.

## Verified Relocations (`5 / 5`)

| Offset | Kind | Target VA | Identity |
|---:|---|---:|---|
| `+0x046` | `R_X86_64_PLT32` | `0x269b140` | `spot_available` (`node115-i3908-spot-available-by-mode-269b140`) |
| `+0x0d5` | `R_X86_64_PLT32` | `0x2761fe0` | `plain_attempt` (`s1226-exchange-03-2761fe0`) |
| `+0x10c` | `R_X86_64_GOTPCREL*` | `0x64df508` | `memcpy@GOT` (`R_X86_64_GLOB_DAT`, 271-B `0x10f` payload copy #1) |
| `+0x147` | `R_X86_64_GOTPCREL*` | `0x64df508` | `memcpy@GOT` (`R_X86_64_GLOB_DAT`, 271-B `0x10f` payload copy #2) |
| `+0x183` | `R_X86_64_PLT32` | `0x2a892f0` | `apply_health_checked` (`node115-node115-exchange-health-check-2a892f0`) |

## Reproduction

- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--edition=2021 --crate-type=bin --crate-name=bole_apply -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 -Csymbol-mangling-version=v0 --emit=obj` (`0` external crates, `0 -C llvm-args`).
- Verify full rebuild, determinism, unit tests, unwind table, relocations, 6 direct callers, and 413 bit-flip controls:
  ```bash
  python3 -B research/work-items/RE-001-node115-bole-apply-2a8bc40/verify.py
  python3 -O -B -m unittest tests/test_bole_apply_2a8bc40_115.py
  ```
