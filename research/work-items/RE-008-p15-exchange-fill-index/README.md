# RE-008-p15: exchange fill-index update 0x369b650 (issue #11389)

Matches node #115 0x369b650..0x369b76c (284 B, one complete FDE): the compiled harness body is equal outside
its 32 unplaced relocation bytes (0 differing bytes, `offline.log`). The relocation fields were left zero in
the build and are masked; none were filled from #115.

## Observations (from #115)
- Owner: `component:exchange` in RE-001-node115-function-owners/owners.tsv.gz.
- Arguments: rdi = self, rsi = key (u64), dl = side (bool), rcx = x by pointer. x keeps a 176-byte value at
  +0x00 and a Vec of 32-byte (20-byte address, u64) rows at +0xb0 (cap, ptr, len).
- Calls, in order: 0x3ce15b0 (L1Map<u64, 176-byte value>::insert on self+0x58, result dropped without glue),
  then per row 0x3cd49f0 (L1Map entry on self+0x88, address key), 0x3f18080 (Entry::or_default),
  0x3ccb380 (inner L1Map entry, key), 0x3f14cd0 (Entry::or_default), store of the u64 at slot+8 when side is
  true and at slot+0x18 when false; then sdallocx of the Vec buffer (flags 0). The cleanup pad frees only the
  Vec.

## Source shape that gives the same bytes (harness/ex/src/lib.rs, `Registry::add_fills`)
- `let Fills { v, vec } = x;` before the insert: moving the Vec out first is what makes the insert share the
  loop cleanup pad (reading `x.vec` after the insert gives 310 B with a second pad).
- `let p = if side { &mut s.0[0] } else { &mut s.0[1] }; p.1 = n;`. Writing the index as `!side as usize`,
  `side as usize ^ 1`, `1 - side as usize`, `usize::from(!side)` or a conditional index gives the same size
  with `shl ebp,4` scheduled two instructions later; `for_each` gives 190 B, `vec.iter()` 298 B. These probe
  variants were run during development and are not part of offline.log.
- The map type is a local stand-in (Vec-backed, `#[inline(never)]` generic insert/entry/or_default in its own
  module padded with filler functions so they land in another codegen unit, as in the sibling 0x369a3d0 probe).
  Only the caller is registered; the callees are registered elsewhere.

## Unknowns
- Real type and field names (stand-ins: Registry, Fills, Slot, Addr). The slot value is 32 bytes with u64
  fields at +8 and +0x18; what the other two words hold is not known from this function.

## Reproduce
See `offline.log` (cargo +1.95.0 build of `harness/`, then `python3 compare.py --build DIR --write`).
`python3 compare.py` checks the stored result; `--register` writes `research/byte-windows/exchange-fill-index-p15.json`.
