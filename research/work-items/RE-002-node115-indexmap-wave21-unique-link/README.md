# RE-002 · Wave 21 RefMut unique insertions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All six previously partial unique insertions from the
[Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
are reproduced from five compiler bodies. Raw equality improves
from 5,622 to 5,958 bytes with direct transfers and to 6,065 bytes
with the 30 outside predictions. No masks remain.

## Choosing a slot pair

Exclude all six FDEs. The three [full insertion runs](../RE-002-node115-indexmap-wave21-core-link/)
supply 32 pair observations each. Use both compiler growth sizes,
then require the outside growth helper to agree. Apply the compiler
helper layouts wherever the target has matches. No helper variant
is added to the byte count.

One 64-byte layout leaves three competing pairs. Compare nonbranch
instructions between the compiler body and each corresponding full
insertion using the [map wrapper signature](../RE-002-node115-indexmap-wave21-map-link/).
In each of the three outside runs the winner is the pair ending at
0x64e6290. For 232 bytes neither compiler helper matches and the
width alone selects the outside pair.

## Local references

The nearest two other insertion functions with two calls to a
compatible finish helper must agree on the destination. The closest
full insertion with the chosen slot pair determines the copy of
each source descriptor. Where a payload cleanup is required, that
full insertion also supplies three agreeing direct cleanup calls.
They distinguish the two identical 1,048-byte compiler bodies.

The [report](linked-comparison.json) records helper variants,
slot choices and controls. All 816 alternative destinations, 114
eight-byte shifts and 6,065 individual bit changes fail. Concrete
application types, unmatched helper bodies and full linkage remain
open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-unique-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-unique.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" \
    -p hl_w21_ihb_bin_mix_t \
    --target-dir "$tmp/mix" -j 2
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/hb_mid/Cargo.toml" \
    -p hl_w21_ihb_bin_hb_mid \
    --target-dir "$tmp/hb_mid" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
