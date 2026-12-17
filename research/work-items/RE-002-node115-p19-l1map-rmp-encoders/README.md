# RE-002: L1Map rmp-serde encoders, part vendored-crates-p19 (node 115, partial)

- Component: `foundation` (research allocation). Every window is tagged `vendored-crates`, with no first-party credit.
- Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Status: partial. The functions in `records.json` match outside their relocation fields. The part list still has most of its functions open.

## Question

Which of the `collect_seq` encoders that earlier censuses left open follow from unmodified rmp-serde 1.3.0 and
serde_core 1.0.229, when they are compiled over an `L1Map` (a `VecDeque` of pairs or a `BTreeMap`) with suitable key and
value types? RE-005-node115-wave20-rmp-serde-c-census lists the 1,321 and 1,337 byte shapes as not reproduced.

## Result

Counts from `census.py --verify` (see `offline.log`): 13 windows, 24,538 bytes, 23,427 raw-equal bytes, 1,268 bytes of relocation fields, 11 distinct compiled bodies, and no other differing byte. Callee roles against registered labels: 79 same.

## Method

- `harness/` holds an independently written `L1Map` and key and value types. Each small crate (`e0` to `g5`) instantiates one group.
- Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, jemalloc, 16 codegen units, `RUSTFLAGS="-C save-temps"`.
- `census.py` compares every compiled rmp-serde or serde_core function of at least 200 bytes with every complete, unregistered
  node 115 function of the same length. All bytes outside the compiler relocation fields must be equal.
- Relocation fields stay as the compiler wrote them. No operand value is copied from the target.
- A string operand must have the same bytes in the target. A panic location must have the same file tail, line and column.
- If a callee is registered, its label must name the same library function. The log counts 132 such agreements and no
  contradiction.

## Observations

- In the target the pair header `write_array_len(_, 2)` is inlined with its constant. In the harness this happens only
  where ThinLTO can import that function. Shards with few maps merged `rmp::encode` with B-tree code, and its body was then
  713 bytes instead of 670 and was not imported. Shards of about 14 maps avoid this.
- In the 2,304 to 2,336 byte shapes the buffered writer takes the key by pointer. This was reproduced only in shards where
  one key type is used both by parents with `serde(flatten)` and by parents without it.
- `0x529ae80` writes a one-byte enum as `Enabled` or `Disabled`. Both strings were checked in the target.

## Inferences and unknowns

- Key and value names in the harness are stand-ins. The code fixes sizes, offsets, strings and how values are passed, not the names.
- Several windows share one compiled body although their callees differ in the target, because the body does not
  depend on the callee. `records.json` lists every destination.
- Callee bodies are not claimed here. The harness versions of `write_array_len`, `write_uint`, `write_str` and the
  B-tree iterator have other lengths than the target functions.

## Reproduce

`serde` 1.0.229 is yanked, so keep the committed `Cargo.lock`. The log was made with these two variables exported:

    export CARGO_TARGET_DIR=$TMPDIR/pk RUSTFLAGS="-C save-temps"
    P=research/work-items/RE-002-node115-p19-l1map-rmp-encoders
    cargo +1.95.0 build --locked --release --target x86_64-unknown-linux-gnu --manifest-path $P/harness/Cargo.toml
    python3 $P/census.py --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
    python3 $P/census.py --verify
    python3 -m unittest tests.test_p19_l1map_rmp_encoders_115

`objects.py` is the relocatable-object reader written by the rust-core workers of this project.

## Next

Values written through `serialize_newtype_struct` (`0x52aa060`), two-variant enums (`0x527c5c0`), slices of enums
(`0x5298230`) and nested maps (`0x52866d0`).
