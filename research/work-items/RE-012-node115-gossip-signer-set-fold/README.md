RE-012 | Signer-set fold of the gossip computed-IP builder (partial: source shape localized, no window matched)

Component gossip (node-runtime), Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the probe is compiled,
never run, and the node is read as bytes. Nothing is registered by this packet.

Targets: 0x543d120..0x543d2a3 (387 B) and 0x543d2b0..0x543d4be (526 B). Each has one caller: 0x543d120 is
called at 0x5b2ac16 in the computed-IP builder 0x5b2aa70 (see the RE-012-node115-gossip-computed-ips packet, step 1),
0x543d2b0 at 0x543d1d5 in 0x543d120. The work allocation labels them serde instances; they are not.

Observed (disassembly, readelf -rW):
- GOT slot 0x64e8d08 holds R_X86_64_RELATIVE 0x4224b30 (the weight projector), called from 0x5b2aaa5 and 0x543d250
  with (out, row value, flag byte, context C). The builder spills its flag argument to [rsp+0xe] and passes its address.
- 0x543d120 takes a 0x60-byte value: a 0x48-byte double-ended iterator whose tag 2 selects a two-slice ring walk
  from the back (rows 0x50 bytes, value at +8), otherwise btree Iter::next_back 0x514e680; a take count at +0x48
  (the builder stores 2 at 0x5b2abf4); &flag at +0x50 and C at +0x58. Per row it calls the projector, turns the
  32-byte result into an owning iterator (capacity i64::MIN selects the tree variant) and calls 0x543d2b0.
- 0x543d2b0 consumes that 0x48-byte owning iterator (tag 2 = ring {cap, ptr, head, len}, 32-byte rows; otherwise
  btree IntoIter, dying_next 0x51dcbd0, keys at leaf +0x60, 20 bytes each) and inserts each 20-byte key through
  0x51d2e70 into the set reached through [rsi].

Inferred source shape (probe/src/main.rs; the types and the stub projector in probe/proj are stand-ins):
    set = project(&c.cur, flag, c).into_it().map(|(k, _)| k).collect();
    set.extend(c.hist.it().rev().take(2).flat_map(|(_, v)| project(v, flag, c).into_it().map(|(k, _)| k)));
with a two-variant map-or-ring container for the history and for the projected keys. Then 0x543d2b0 is
<Map<MIntoIter<[u8;20],u64>, _> as Iterator>::fold::<(), &mut map_fold<..>> and 0x543d120 is the fold of
Map<Take<Rev<MIter>>, _> that FlattenCompat::iter_fold calls, with the flatten closures inlined.

Result (offline.log, compare.py 4 16):
- codegen-units 4: two 526-byte functions with the same 137 instructions as 0x543d2b0. One is the FlattenCompat
  fold::flatten closure (the Map fold inlined into it, so argument roles differ in the first instructions); the
  other is the fold of the first collect. Both differ in 45 bytes outside relocations. Not a match.
- codegen-units 16: the function with the 0x543d2b0 signature exists but is 396 bytes. It lacks the peeled
  ring-only loop at 0x543d2fb..0x543d367; the rest of the code has the same layout. The outer fold is split
  into a 254-byte FlatMap fold and a 336-byte Rev::try_fold, where node 115 has a single 387-byte function.
- codegen-units 2, 3, 5, 6, 8, 9, 12 and 21 (second run in the log): 5 and 9 give the units-4 result, and 6, 12 and
  21 give the units-16 result. 2, 3 and 8 inline the folds into larger functions. None of the logged unit counts
  gives a standalone 526-byte function with the 0x543d2b0 signature. Earlier unlogged trials (an into_keys
  iterator, swapped match-arm or variant order, #[inline] on next/next_back/it) did not help; they are not evidence.

Working hypothesis (unverified): in node 115 the Map fold is in a different codegen unit from the flatten closure
but in the same unit as MIntoIter::next and btree IntoIter::next. Pre-LTO inlining would then produce the peeled
loop. In this small crate rustc 1.95 places those three in different units (-Zprint-mono-items).

Reproduce: python3 compare.py 4 16 (cargo +1.95.0, crates from probe/Cargo.lock offline; set PROBE_TARGET to
keep the build directory).
