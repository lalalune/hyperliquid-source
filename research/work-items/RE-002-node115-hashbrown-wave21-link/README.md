# RE-002 · Hashbrown versioned table locations in Waves 13 and 21

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 21](../RE-002-node115-indexmap-hashbrown-wave21-census/)
and [Wave 13](../RE-002-node115-wave13-monomorph-census/) harnesses
rebuild the original compiler bodies for thirteen FDEs. Placing all
204 fields raises the match from 5,822 to 6,638 of 6,638 bytes. The
#8801 registry has no prior partial substitutions here. The already
[linked](../RE-002-node115-json-ordered-map-link/) drop at 0x5c59ba0
is excluded.

| Operation | Crate version in harness | FDEs | Bytes |
| --- | --- | ---: | ---: |
| drop_inner_table | 0.15.2 | 4 | 624 |
| drop_inner_table | 0.16.1 | 2 | 312 |
| remove_entry and insert | 0.16.1 | 2 | 1,012 |
| find | 0.15.2 | 1 | 284 |
| scope guard cleanup | 0.16.1 | 2 | 448 |
| reserve_rehash | 0.16.1 | 1 | 2,004 |
| reserve_rehash | 0.15.2 | 1 | 1,954 |

## Placement

Both versions emit the same 156-byte drop template before relocation.
The six independently placed copies use different source locations.
The [comparison](linked-comparison.json) keeps each compiler symbol,
member, version, source digest and destination. All thirteen ranges
are excluded before gathering external references. For each function
the nearest external instruction referencing the same vendored version
identifies a location record. The closest records to that anchor
matching the compiler file, line and column supply 69 ambiguous
locations. The two IndexMap locations use the vendored path suffix.
Twenty further locations are unique.

The 0.16.1 reserve at 0x4efa590 calls the two guards compiled with it.
The 0.15.2 reserve at 0x4efc810 uses the two nearest compatible outside
guards, also independently [linked](../RE-002-node115-hashbrown-raw-link/)
for that version. The 285-byte foldhash initializer fails every
candidate. The [earlier seed evidence](../RE-002-node115-hashbrown-seed-link/)
identifies the named 56-byte storage. Both disjoint references and
their connecting call are rechecked.

For both reserves the nearest overflow string reference gives
0x49bd80 and fails. The surrounding vendor panic sites at 0x4ecf3aa
and 0x4efef5c agree on 0x918ebe, the same 0.15.2 descriptor and
the panic slot. Their string address supplies both predictions,
including the 0.16.1 call with a different descriptor. All 296
alternate destinations, 204 shifts by eight and 6,638 individual
bit mutations fail. The final comparisons use no masks. No outside
helpers or other library code are counted. These placements do
not recover a complete original Cargo graph.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither the node nor
the generated harness executables run.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-wave21-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-tables.XXXXXXXX")
git show b4052542e746287a2cc21df5a01db81d0fee99d7:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
export RUSTFLAGS='-C save-temps' CARGO_BUILD_JOBS=2
for lane in hb16 im_large mix; do
    pkg="hl_w21_ihb_bin_$lane"
    if [ "$lane" = mix ]; then pkg=hl_w21_ihb_bin_mix_w; fi
    cargo +1.95.0 build --target "$target" --release --locked --offline \
        --manifest-path "$wave/harness/$lane/Cargo.toml" -p "$pkg" --target-dir "$tmp/$lane"
done
w13=research/work-items/RE-002-node115-wave13-monomorph-census
cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$w13/harness/Cargo.toml" --target-dir "$tmp/w13"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
