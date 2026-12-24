# Book level maps, second crate copy: L1Map<NonZero<i64>, Level<M>> rows visitor over rmp MapAccess (0x5980c10, 0x5990340)

Status: **matches** for two #115 functions of 1,321 B each (2,642 B, 2,510 raw-equal bytes; every byte
outside the relocated fields is equal). Compiled from source with rustc 1.95.0 (ThinLTO, 16 codegen units,
prefixed jemalloc), compared post-ThinLTO with census.py from RE-008-alt-state-decoders.

## What the functions are
`<L1Map<NonZero<i64>, book::Level<M>>::deserialize::Rows as Visitor>::visit_map` over
`&mut rmp_serde::decode::MapAccess<ReadRefReader<[u8]>>`: reads (price key, level) pairs into a vector with
the hinted capacity, then builds the map through `L1Map::from_unique_rows` (0x4db2b80 / its exact copy
0x4db5310). The level rows are 136 B. Elements are dropped through 0x5b10a50 on the error paths.

These are the second-copy twins of 0x27ccc70 / 0x279c010 (RE-001-node115-spot-levels-27ccc70). They differ from
the first copy only in the hinted-capacity register form, which the RE-005 L1Map harness world reproduces.

## Observations, inferences, unknowns
- Observed: both target functions equal the probe body outside relocations; census.py's operand check classifies
  every relocated field (7 direct calls to function starts, 9 GOT function slots, 1 external GOT, 1 constant,
  2 PLT or data).
- Inferred: M is SpotMarket for one and PerpMarket for the other. The probe's Spot and Perp instances compile to
  identical bytes and their callees in #115 do not separate them (the from_unique_rows callees are exact copies,
  the any_inner callees are unidentified), so the labels do **not** say which address is which market.
- Unknown: the real names of the key and level types; `NonZeroI64` and `book::Level` are layout stand-ins.

## Source
`harness/` is a copy of research/work-items/RE-005-i3912-l1map-rmp-visitors/harness with two changes:
- `l/src/book.rs`: `Half::levels` is keyed by `NonZeroI64` (signed nonzero key, as in the spot-levels packet).
- `l/src/levels.rs` (new, called from `exercise_all`): decodes `L1Map<NonZeroI64, Level<SpotMarket|PerpMarket>>`
  with rmp_serde::from_slice, plus a second BTreeMap consumer and address-taken from_unique_rows. These are
  build devices that keep the codegen-unit split; they are not claims about the node.

## Reproduce
```
D=research/work-items/RE-001-node115-foundation-level-maps-hinted-5980c10
(cd $D/harness && CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
   cargo +1.95.0 build --release --offline --locked)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $D --verify --rebuild $OUT/release/deps
```
offline.log holds the commands and outputs. census.json symbols were rewritten after `--write` to the neutral
market label above (the tool picked the Perp symbol for both).
