# RE-002 · Wave 21 IndexMapCore payload layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The remaining eight partial IndexMapCore full insertions in the
[Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
use five compiler layouts. Exclude all eight from outside call searches.
Direct placements take raw equality from 8,811 to 9,519 bytes. All
227 placements reproduce 9,707 bytes with no masks.

## Growth and reserve pairs

The [core insertion replay](../RE-002-node115-indexmap-wave21-core-link/)
identifies three outside runs by common reservation functions and
source descriptors. The runs have 29, 27 and 32 outside users for this
measurement. The final run supplies all 32 distinct pairs. The first
has 29 landmarks in ascending slot order. Filling its three gaps gives
three assignments for the second run through shared compiler bodies.
The two unused pairs are distinguished by the growth strides.

The compiler uses IndexMap 2.7.1. Source locations use the prior
2.10.0 line survey where the former coordinates are absent. The
[report](linked-comparison.json) records both sets of coordinates.

## Payload cleanup

For each second-run layout with cleanup calls, a nearby outside
insertion using the same slot pair has two agreeing direct cleanup
transfers. Repeat their destination for all three compiler calls.

In the first run, nearby destructor families are identified by
three or more outside insertions with agreeing cleanup triples.
The 112-byte layout has two remaining 72-byte vector stride
variants after excluding outside callers. Try them in address order
for bucket and payload respectively. Both assignments agree and
reversing them fails. The 160-byte layout has a unique local
destructor using a second field at offset 56 and its raw-table
count at offset 88. The 232-byte layout has no cleanup calls.

The controls reject 553 alternative destinations, 227 eight-byte
shifts and 9,707 individual bit changes. Application types, helper
variants and full linkage remain separate questions.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-payload-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-payload.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" \
    -p hl_w21_ihb_bin_mix_t -p hl_w21_ihb_bin_mix_v -p hl_w21_ihb_bin_mix_x \
    --target-dir "$tmp/mix" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
