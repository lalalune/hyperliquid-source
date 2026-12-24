# RE-004 (i3908): node 115 bole quote 0x2c62820 (partial reconstruction, not byte-identical)

Target: Linux x86-64 node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
FDE 0x2c62820..0x2c64862 (8,258 B). Owner: l1-shared, own-location rule (Location 0x644d5d8 =
l1/src/bole/user_state.rs:239:44, passed to the track_caller GOT callee 0x64e7830). Callers: the two-leg
Wei settle 0x2c619b0 (RE-004-node115-wei-two-leg-settle, 2 calls) and 0x2c64870 (2 calls).

**Status: partial.** No window is registered. The rebuild in harness/ is 8,263 B against 8,258 B; 913 of
the node's 1,667 instructions align after normalising registers and stack offsets (offline.log). It is a
working model of the function's logic, constants, layouts and call order, not a match.

## Observed (from the node 115 disassembly)

* Signature (out: 0xf8-byte Option result, self rsi, req rdx). Request: op tag @0 (u64, values 0..3),
  amount @8, user-bole ref @0x10, pools ref @0x18, token @0x20, 20-byte user @0x28, flag byte @0x3c (the
  layout RE-004-node115-wei-two-leg-settle builds). self+0x60 is a 12-byte time copied once; self+0x90 is
  passed as the metadata argument.
* Entry: the registry (pools+0x20) map at +0 is searched for the token (tree 0x35bf460 / ring 0x4556410,
  no bounds test); absent gives result tag 2.
* A loop over an on-stack array of three Option<f64> (None, Some(0.99), Some(0.9); stores 0x3fefae147ae147ae
  and 0x3feccccccccccccd). Loop state tag starts at 4; tags 3 and 4 continue, anything else exits. Exit: 3
  or 4 give out tag 3, 2 gives out tag 2, 0/1 copy the state without the user bytes and a trailing bool.
* Reserve lookup, five times: pools map (0xb8-byte rows, tree search inlined, ring search 0x24cb0a0), then
  the registry map (ring 0x4556410, tree 0x35bf460 out of line). Reserve fields used: +0 Option tag (byte
  test) and value, +0x10 price, +0x18 cash, +0x20 fee, sides at +0x40/+0x60 (total, cap, user cap, index)
  selected by (tag << 5) | 0x40. Position rows are 40 B; shares at (tag & 1) * 16 + 8.
* Constants: 1e14 scale (0x5af3107a4000), 100 USD minimum (0x5f5e100) via 0x4217e60 rounded(.., up=true),
  0.95e14 / 0.90e14 target utilisation chosen by the flag, 1e15 cap and x100 before 0x4217e60(up=false),
  ltv transform 2v/(1+v) below 0x2d79883d2000 else (1+v)/2 when the flag is set, scale factor accepted in
  [0.0, 1.01], f64 to u64 saturating.
* Callees: health 0x2bbd0b0 (3 calls, last argument Option<token>), apply 0x2bbf970 (reserve by value,
  is_borrow, decrease, 0, &amount, &shares), GOT 0x36a0040 (equity, with the Location above), 0x36a0fe0
  (target delta), 0x369ff10 (utilisation, error value 4), 0x36939f0 (minimum leg, success 13, error passed
  through), 0x36945b0 (direction, success 17), 0x36a0200 (accrue: &mut reserve, &time, registry+0x20),
  overflow alerts at l1/src/qtys/impl_wei.rs:6:1 (three) and l1/src/qtys/mod.rs:835:1 (one).
* Error values stored: 0xc (conversion), 4, 1, 8, and the minimum-leg value unchanged.

## Inferred (names and meaning, not proven)

The function quotes one borrow-lend operation (Borrow, Supply(amount), Repay(amount), Withdraw) on a
cloned user state, retrying with 99% and 90% of the amount; side = tag & 1 (borrow leg first, as in
RE-010-node115-exchange-three-bodies). Field and type names in harness/ are placeholders. The source is
harness/l1/src/bole/user_state.rs; callees are opaque stand-ins (black_box bodies).

## Known differences (open)

1. Registry tree search: the node calls 0x35bf460 out of line at all five registry sites; the rebuild
   inlines every search_tree instance (all sit in one codegen unit, and ThinLTO imports them).
2. Drop glue: the node inlines the user-bole drop (BTreeMap drop 0x24738f0 on error paths, an inlined
   dying_next loop for the previous loop state); the rebuild calls drop_in_place out of line.
3. Health level test: the node keeps ((used > margin) xor 3) >= required, with required = flag xor 3 spilled
   at entry; the rebuild folds it to an and.
4. Frame 0x9c8 in the node against 0x608 rebuilt: the node keeps more copies of the attempt state
   (memcpy calls of 0xa7, 0xdf and 0xff bytes).

## Reproduce

    python3 research/work-items/RE-004-i3908-bole-quote-2c62820/compare.py --build

Needs rustc 1.95.0 (rustup toolchain 1.95.0), the vendored crates under src/ named in harness/Cargo.toml,
and git lfs pull for the node binary. Harness source is clean-room Rust under MIT.
