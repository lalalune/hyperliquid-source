# RE-007: node 115 0x44831a0 leverage update, extent-mismatch comparison

Target: Linux x86-64 node 115 (`a6e2897c...5301`), FDE `0x44831a0..0x44834f3` (851 B), ten direct callers.
Clean-room source: `src/node115-risk-leverage-update` (MIT). Behaviour of this function is already
described by `RE-007-node115-leverage-aggregate-source` (no byte window); this packet adds the first
byte-level comparison and registers the window as **extent mismatch: no byte comparison, no credit**.

Run `python3 research/work-items/RE-007-node115-risk-leverage-update/verify.py` (offline check of the
committed body) or `--rebuild` (cargo/rustc 1.95.0, rebuild twice, require identical files).
The raw output is in `offline.log`.

## Observations (from the target bytes, checked by verify.py)

- Direct calls: `0x4717860` (user map `IndexMap<[u8; 20], _>::get_mut`), `0x47172c0` (`hash_one`
  for a u64 key), `0x3ed2d10` (`IndexMapCore::get_index_of`); all three are registered vendored windows.
- GOT calls: four to the quantity overflow sink `0x4524e40`, one to `panic_bounds_check` `0x1680cbf`.
- Panic/report locations: `l1/src/qtys/impl_ntl.rs:26:1`, `l1/src/qtys/mod.rs:833:1`,
  `l1/src/qtys/impl_sz.rs:9:1` (twice), vendored `indexmap/src/map.rs:820:30` (the index in
  `get_mut`, line 820 column 30 of indexmap 2.10.0 `map.rs`).
- The position bucket is 0x48 bytes with the value first (hash +0x38, key +0x40); value fields
  read at +0x00, +0x08, +0x10, +0x18/+0x20 (selected by the sign of the size), +0x28 (signed size)
  and +0x30 (u32 leverage). The aggregate is the u64 at +0x48 of the user map value.
- Leverage divisions have no zero check; the old leverage is compared first and the function
  returns without writing when it is unchanged.

## Inferences (not proven by bytes)

- Leverage is `NonZeroU32` (no division-by-zero check).
- The value-first bucket order needs a niche near the start of the value; `NonZeroU64` for the
  +0x00 field reproduces it with rustc 1.95.0. The real type of that field is unknown.
- Field loads are shared by both margin computations in the target, which fits a `&mut self`
  method that computes the old margin, stores the leverage and computes the new margin.
- All names.

## Result and blocker

`offline.log` shows the rebuild is 1125 B against the 851-B FDE (extent mismatch). The build calls the
user-map `get_mut`, a u64 hash and `IndexMapCore::get_index_of`, plus the sink and the bounds panic
through the GOT. The target calls the complete `hash_one` out of line; this small harness inlines the
SipHash finish and calls only `<u64 as Hash>::hash`. That inlining depends on the whole program (many
u64-keyed maps call `0x47172c0` in the target), so the window stays unmatched. The `mod.rs:833` location
line is not reproduced: the build only matches the file.

## Not covered

Relocation-level comparison, the callers, the vendored callees (already registered) and the sink.
