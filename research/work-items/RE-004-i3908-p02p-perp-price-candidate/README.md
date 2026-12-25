# RE-004 (`#3908`) p02p: perp price projection 0x4525b70

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes. The folder name still says
`candidate`; the body was one until 2026-12-25.

## Result

The independently written Rust in [perp.rs](perp.rs), [px.rs](px.rs) and [units.rs](units.rs) compiles
(rustc 1.95.0, thin LTO, 16 codegen units) to a body of the same length as `0x4525b70` (1,054 B, one
`.eh_frame` FDE). 994 bytes are raw-equal, the other 60 are the 15 relocation fields, and **0 bytes differ
outside them**. The relocation fields are the compiler's own; they are not filled in from the node, and the
call targets are not claimed as identical functions (see `--operands` in [offline.log](offline.log)).

## Observations from the node

- Owner: `l1` perp metadata. The two panic locations read from the node are `l1/src/perp_meta.rs`
  163:38 (`Option::unwrap` of the asset row, location `0x64768a8`) and 287:28 (`6 - decimals`
  subtraction overflow, location `0x6478258`). RE-001 owners.tsv gives `lead assets`.
- Arguments: out pointer (`rdi`, the 0x70-byte error envelope with `Ok` niche `0x1a2`), quote
  (`rsi`: num f64, den f64, limit f64, cap u64), asset id (`rdx`), perp metadata (`rcx`).
- `limit > cap as f64` returns `Ok(0)`; so do a non-finite `num` or `den`, `|den| < 1e-15` and a
  non-finite ratio. Otherwise `Decimal::from_f64` (rust_decimal `base2_to_decimal`, `0x5c43c60`), the
  asset row (`asset / 10000` must be the dex, rows of 32 bytes, szDecimals at +0x1d), `6 - szDecimals`
  places, the shared scaler through the GOT slot `0x64e6468` (`0x421e9d0`) in mode 2, and a nonzero check.
  Scale errors and zero units both return error tag `0xad`; the unused `ok_or` error is dropped through
  `0x3d57b80`.
- The same shape as the registered spot twin `0x3c476a0` (RE-004-spot-price-115), whose `units.rs` this
  packet reuses unchanged.

## What closed the last difference

Earlier versions scaled the decimal and rejected zero inside the function's own crate. That left 84 bytes
different at `0x389`..`0x3f4`: the order in which the merge block stores `Err(0xad)`. Two things are needed
together for the node's order and for the undefined word at +8 of that error:

- the constructor `Px::from_decimal` is in another crate than the caller and has no `#[inline]`, so LLVM inlines it
  and not the MIR inliner (with `#[inline]` the store order is wrong again);
- the mapping of the scale error to `Invalid` and the zero check are both inside it. With only the zero check
  there, the word at +8 becomes a known zero and one `xor eax, eax` too many appears (1,056 B).

540 forms were compared in one build; 24 match. They differ in whether the constructor takes the decimal by value,
by reference, or the finished scale result, and in the spelling of an explicit zero test before `NonZeroU64::new`;
all return `Ok(f(..)?.get())` in the caller. Forms without the explicit zero test do not match. So the bytes do not
determine the exact source text, and the separate crate is an inference from the bytes, not an observation.

## Files

- `perp.rs`, `px.rs`, `units.rs`: the source. Dependencies come from RE-004-i3913-a-trial-rates (rust_decimal 1.36.0,
  offline, locked).
- `replay.sh`: builds twice and runs `census.py --build` (the body must equal `bodies.bin`).
- `census.py`: `--verify` checks the committed window against the node; any byte outside the relocation fields
  that differs fails.
- `bodies.bin`, `windows.json`: the compiled body, the window and its relocations.

## Panic locations (2026-12-23 follow-up)

The lookup (`Meta::get`, `Meta::price_decimals`) now lives in [l1/src/perp_meta.rs](l1/src/perp_meta.rs), a
path module of perp.rs compiled with `--remap-path-prefix PACKET/l1=l1`, with the unwrap on line 163 column 38 and
`MAX_DECIMALS - a.decimals` on line 287 column 28. The rebuild now loads Location records for
`l1/src/perp_meta.rs` 163:38 and 287:28, the two the node loads (operand listing in offline.log, relocations at
+0x407 and +0x414).
