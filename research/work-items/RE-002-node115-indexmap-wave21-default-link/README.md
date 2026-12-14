# RE-002 · Wave 21 entry defaults

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nine previously partial `or_default` FDEs from the
[Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
improve from 1,882 to 2,021 raw equal bytes. The replay covers 35
PC-relative transfers and one seven-byte TLS relaxation. It compares
every final byte with no masks.

## Slot selection

The [unique insertion analysis](../RE-002-node115-indexmap-wave21-unique-link/)
supplies outside helper families. For each wrapper, the nearest
outside call to the family identifies the local group. The compiler's
two growth sizes supply the entry width. For the ambiguous 112-byte
layout the other candidate already has an outside caller. Picking
the closest *destination* by address had failed on three wrappers.

The panic coordinate `map/core/entry.rs` line 202 column 26 has
four copies. The nearest outside reference selects 0x6493b60 or
0x64b0f90. The [report](linked-comparison.json) records the callers,
growth sizes and alternatives.

## RandomState at 0x4717d30

Three outside users of the matching slow TLS initializer agree on
its address and the signed displacement −1,104. Each loads an
immediate before testing the byte at FS plus that displacement
plus 16. In the compiler body the register is R15. The standard
x86-64 GOTTPOFF initial-exec to local-exec relaxation replaces
the GOT load with an immediate move to that register. The replay
records the original count before applying this relaxation. The
35 remaining fields use the ordinary displacement checks.

The closest TLS witness loads two 16-byte halves of one empty
table at 0x648f9c8. This corrects a failed nearest-data prediction.
At the slow call the first empty map is initialized and the second
map is pending. Two local 32-byte-stride cleanup variants fit. The
one also used by slow TLS callers fails. The other variant succeeds.
The nested cleanup of the insertion itself also fails.

The controls reject 295 alternative destinations, 35 shifted
transfers, the shifted TLS offset and 2,021 individual bit changes.
Concrete types and unmatched helper bodies remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-default-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-default.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/im_small/Cargo.toml" \
    -p hl_w21_ihb_bin_im_small \
    --target-dir "$tmp/im_small" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
