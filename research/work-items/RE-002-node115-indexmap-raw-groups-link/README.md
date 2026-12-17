# RE-002 · IndexMap erasure and hashbrown lookup groups

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two independent Rust 1.95.0 builds of [the layout probe](probe.rs)
and the [version harness](../RE-002-node115-indexmap-version-link/)
give all 11 registered function bodies. Initial agreement was 4,380 of
4,868 bytes. After placement all 4,868 bytes agree with no masks.

| Method | ELF virtual starts | Bytes |
| --- | --- | ---: |
| hashbrown find | 0x26fe810, 0x3ee63c0, 0x3ee64f0, 0x4eff000, 0x4eff280 | 1,516 |
| IndexMapCore entry | 0x3ed6200, 0x3ed6350 | 656 |
| IndexMapCore swap_remove_full | 0x26f5d10, 0x3ed3cb0, 0x3ed4640 | 2,325 |
| IndexMap erase_index | 0x3ec5d20 | 371 |

## Evidence

The [report](linked-comparison.json) retains the original census representatives,
the newly compiled symbols, source and target hashes, field roles, caller sites
and rejected alternatives. The [completeness check](partial-comparison.json)
accounts for all 122 fields. There are 61 GOT references, 58 source locations
and three string references. Shifting each destination by eight changes 128
bytes in total. All 398 alternate descriptor and string assignments fail.
Each of 4,868 single-bit changes independently breaks a body comparison.

* Compare complete source sections and relocation layouts against the
  [Wave 3](../RE-002-node115-thinlto-wave3-census/),
  [Wave 5](../RE-002-node115-rust-vendor-wave5-census/),
  [Wave 6](../RE-002-node115-rust-vendor-wave6-census/) and
  [Wave 7](../RE-002-node115-rust-vendor-wave7-census/) archives.
  Each target start and end must match the authenticated ELF FDE.
  The earlier labels remain historical hypotheses. The indexmap 2.10.0
  and hashbrown 0.15.2 probe gives the same unlinked code even for
  0x3ee63c0, where earlier candidates included hashbrown 0.14.5.
* Exclude all 11 measured bodies and the Wave 20 IndexMap and hashbrown
  records from the [descriptor grouping](../RE-002-node115-hashbrown-raw-link/).
  The two outside references bracketing each of ten methods agree on
  hashbrown raw/mod.rs line 1886. For the other method at 0x3ec5d20,
  the earlier reference disagrees. Seven outside callers also call
  methods referencing a single descriptor group at 0x647a820. That group
  matches the following reference. Both surrounding sites are retained.
* Four core.rs line 75 panic descriptors correspond to four copies of the
  15-byte string `index not found`. Outside argument setups pair three
  descriptors with three different strings in address order. Under the
  one-copy-per-group hypothesis this leaves 0x5f44dc for 0x6437898 in
  the isolated 0x26f5d10 method. The order predicts the same pairing.
  The measured operand only tests this assignment. All three other strings
  fail there. No string or helper bytes count in the function total.

This is evidence of compatible code and layouts. Original key and value
types, exact crate versions, remaining callers and whole-library identity
remain open. The next question is which of the identical lookup bodies
the outside map wrappers call.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7.
Follow the [indexmap 2.10.0 version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through its locked build, keeping its shell variables. Repeat with a
fresh build directory. The probe extends the [Wave 4 layout test](../RE-002-node115-indexmap-wave4-link/probe.rs)
with extra 20-byte key payload choices. No executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-raw-groups-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
mkdir -p "$tmp/probe"
dfile=$(grep -l 'indexmap-2.10.0/src' "$deps"/indexmap-*.d)
lib="$deps/lib$(basename "$dfile" .d).rlib"
rustc +1.95.0 --edition=2021 --target "$target" -L dependency="$tmp/build/release/deps" \
  --crate-name indexmap_probe -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern indexmap="$lib" -L dependency="$deps" --out-dir "$tmp/probe" "$packet/probe.rs"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" "$tmp/probe"
```

The [offline log](offline.log) records both replays.
