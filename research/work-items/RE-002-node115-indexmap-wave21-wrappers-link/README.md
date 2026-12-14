# RE-002 · Wave 21 full-insertion wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eleven wrappers from the [Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
remain after the [distinct-template replay](../RE-002-node115-indexmap-wave21-map-link/).
Direct transfers improve raw equality from 13,302 to 14,328 bytes.
All 323 transfers reproduce the full 14,569 bytes without masks.

## Outside references

Exclude all eleven FDEs. Two other full-insertion runs contain 32
members each. The remaining 21 wrappers in the third run leave
eleven slot pairs to assign. The first run supplies growth sizes and
outside cleanup profiles. The same source markers, vector constants
and key-hash selection apply as in the distinct-template replay.

* Widths 112, 160 and 192 have unique slot pairs.
* For the two 56-byte entries, the outside callers share a destructor
  with a release profile that distinguishes the two layouts. Match
  its vector payload against the corresponding first-run cleanup.
* For the two 48-byte entries, each first-run insertion has one
  outside 390-byte caller. Assign the wrappers in caller order.

The 112-byte entry uses a cleanup from both outside callers.
The larger entries have nested cleanup offsets which, relative to
their first field, reproduce the paired insertion's release offsets.
All payload assignments check the number of distinct cleanup
variants and use the observed bucket-before-payload ordering.

## Folded address choices

For the four identical 24-byte entry wrappers, all four remaining
growth slots point to one address and all four reserve slots to
another. This leaves the original slot order ambiguous from outside
references alone. Enumerate the 24 bijections over the four pairs
from the first insertion run. Compare the SHA-256 of each complete
candidate to the registered FDE digest. Exactly one assignment
passes all four comparisons. This part is a constrained search
using the target digests. It cannot identify a unique Rust type.
The [report](linked-comparison.json) preserves all candidate hashes
and all assignments.

All 318 alternative destinations, 323 shifted displacements and
14,569 individual bit flips fail. The helper bodies and full
build graph remain separate questions.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-wrappers-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-wrappers.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" \
    -p hl_w21_ihb_bin_mix -p hl_w21_ihb_bin_mix_b -p hl_w21_ihb_bin_mix_d -p hl_w21_ihb_bin_mix_z \
    --target-dir "$tmp/mix" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
