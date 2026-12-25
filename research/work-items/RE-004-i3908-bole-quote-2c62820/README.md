# RE-004 (i3908): node 115 bole quote 0x2c62820 (partial reconstruction, not byte-identical)

Target: Linux x86-64 node 115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301),
FDE 0x2c62820..0x2c64862 (8,258 B). Owner: l1-shared, own-location rule (Location 0x644d5d8 =
l1/src/bole/user_state.rs:239:44, passed to the track_caller GOT callee 0x64e7830). Callers: the two-leg
Wei settle 0x2c619b0 (RE-004-node115-wei-two-leg-settle, 2 calls) and 0x2c64870 (2 calls).

**Status: partial.** No window is registered. The rebuild in harness/ is 8,007 B against 8,258 B. Of the
node's 1,667 instructions, 1,423 are matched order-independently (multiset overlap after normalising
registers and stack offsets) and 794 align in sequence (difflib). offline.log has every run; the earlier
states were 8,263 B with 913 aligned (first version) and 7,988 B with 920 aligned and 1,414 matched (registry
lookups as base methods). The sequence alignment is fragile: the float to u64 change below brings the code
closer to the node (one conversion, as at 0x2c6396d..0x2c639c1) and raises the multiset count, but shifts
the alignment. It is a working model of the function's logic, constants, layouts and call order, not a match.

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

1. Registry lookups (narrowed 2026-12-24). The registry lookups now go through two non-generic base
   methods, Registry::reserve and Registry::has (base built with 256 codegen units). The rebuild then calls
   search_tree out of line as the node does at 0x35bf460, and keeps the ring search
   (VecDeque::binary_search_by) out of line as the node does at 0x4556410 and 0x24cb0a0 (offline.log,
   call lists). Inference, not measured here: the extra base-crate call level puts search_tree one ThinLTO
   import level deeper, where the decayed import limit no longer admits it. Four of the five registry sites now have the node's shape (root
   test inline, tree and ring calls). The fifth (the lookup before the equity call) is not inlined: the
   inliner remark gives cost 180 against threshold 45 (offline.log, --inline-remarks). 45 is the LLVM
   threshold for a call site it rates cold (block frequency below 2% of the function entry by default).
2. Drop glue: the node inlines the user-bole drop (BTreeMap drop 0x24738f0 on error paths, an inlined
   dying_next loop for the previous loop state); the rebuild calls drop_in_place out of line. The inliner
   remarks show the same cause as the fifth registry site: the drop_in_place glue of UserBole, Applied and
   the optional attempt result, and BTreeMap::clone, are refused at threshold 45 (cold sites).
3. Health level test: the node keeps ((used > margin) xor 3) >= required, with required = flag xor 3 spilled
   at entry; the rebuild folds it to an and.
4. Frame 0x9c8 in the node against 0x608 rebuilt: the node keeps more copies of the attempt state
   (memcpy calls of 0xa7, 0xdf and 0xff bytes).

## Float to u64 conversion (observed, 2026-12-24)

The node converts the scaled amount once (0x2c6397d cvttsd2si): a non-finite product becomes 0.0, a product
outside [0, u64::MAX] is clamped with maxsd/minsd, and an in-range product is used as is. The harness now
selects the value first and converts once (to_u64 in user_state.rs); before, it clamped unconditionally.

## Cold call sites (inference, 2026-12-24)

The remaining inlining differences share one cause: in the rebuild the call sites in the later part of the
attempt body have a static block frequency below 2% of the function entry, and in the node they evidently
do not (the node inlines them). A plausible source of the low frequencies (inference) is the chain of early returns of the
inlined mul_div helper (divisor test, u128 to u64 conversion), each of which the static branch heuristics
predict at about even odds.
As a diagnostic only, --extra-rustflags=-Cllvm-args=-cold-callsite-rel-freq=1 lowers the cut-off to 1%:
the fifth registry site is then inlined, all five tree and all nine ring searches are out-of-line calls as
in the node, and 949 of 1,667 instructions align (8,176 B; offline.log). That flag is not part of the recipe
and nothing shows that #115 was built with it: the open question is which source shape gives the attempt
body of the node its higher static frequencies (fewer or differently predicted early returns before the
equity call).

## Reproduce

    python3 research/work-items/RE-004-i3908-bole-quote-2c62820/compare.py --build
    python3 research/work-items/RE-004-i3908-bole-quote-2c62820/compare.py --build --inline-remarks

Needs rustc 1.95.0 (rustup toolchain 1.95.0), the vendored crates under src/ named in harness/Cargo.toml,
and git lfs pull for the node binary. Harness source is clean-room Rust under MIT.
