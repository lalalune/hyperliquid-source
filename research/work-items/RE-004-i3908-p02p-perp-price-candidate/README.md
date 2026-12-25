# RE-004 (`#3908`) p02p: perp price projection 0x4525b70, unmatched same-extent candidate

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
addresses. The node was read, never run. No acceptance gate changes.

## Result

**Partial.** The independently written Rust in [perp.rs](perp.rs) and [units.rs](units.rs) compiles
(rustc 1.95.0, thin LTO, 16 codegen units) to a body of the same length as `0x4525b70` (1,054 B, one
`.eh_frame` FDE). 910 bytes are raw-equal; outside the 15 relocation fields, 84 bytes differ, all in one
block at function offsets `0x389`..`0x3f4`. The window is registered as an **unmatched same-extent
candidate**: it counts as a comparison, not as a match. Every number here is in [offline.log](offline.log)
(`bash replay.sh --operands`, two builds, then the two disassembly excerpts).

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

## The difference

At the merge block that returns `Err(0xad)` the node first copies the stale payload words (+6, +2, the
96 bytes at +0x10) and then stores the tag and the word at +8; the rebuild stores the tag first, then +2,
+6, +8 and the 96 bytes. Same instructions, different order (8 instructions move); see the end of
offline.log.

## Forms tried without effect (scratch builds, not part of the replay)

`and_then`, `match`, `let-else`, `ok().and_then(NonZeroU64::new)`, `or(Err(..))`, `map_err` with an
explicit drop, returning `Result<u64, _>` from the helper, `map(NonZeroU64::get)` in the caller, codegen
units 1/2/4/8/32, and other layouts of the error enum. The `(cap as f64) < limit` load order was needed
for the rest of the function to match.

## Files

- `perp.rs`, `units.rs`: the source. Dependencies come from RE-004-i3913-a-trial-rates (rust_decimal 1.36.0,
  offline, locked).
- `replay.sh`: builds twice and runs `census.py --build` (the body must equal `bodies.bin`).
- `census.py`: `--verify` checks the committed window against the node; the differing offsets must equal the
  recorded list, and the label must say `unmatched same-extent candidate`.
- `bodies.bin`, `windows.json`: the compiled body, the window, relocations and the recorded differences.

## Panic locations (2026-12-23 follow-up)

The lookup (`Meta::get`, `Meta::price_decimals`) now lives in [l1/src/perp_meta.rs](l1/src/perp_meta.rs), a
path module of perp.rs compiled with `--remap-path-prefix PACKET/l1=l1`, with the unwrap on line 163 column 38 and
`MAX_DECIMALS - a.decimals` on line 287 column 28. The rebuild now loads Location records for
`l1/src/perp_meta.rs` 163:38 and 287:28, the two the node loads (operand listing in offline.log, relocations at
+0x407 and +0x414). The body is unchanged (same bodies.bin digest); windows.json changed only in symbol hashes
(the committed windows.json no longer reproduced on main before this change: rust_decimal and units hashes).
`python3 tools/panic_locations_115.py research/work-items/RE-004-i3908-p02p-perp-price-candidate` reports
2 first-party locations, 0 without harness code. The 84-byte store-order difference is unchanged.
