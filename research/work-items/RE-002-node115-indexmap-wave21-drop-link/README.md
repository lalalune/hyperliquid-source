# RE-002 · Wave 21 IndexMap destructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [hb_small harness](../RE-002-node115-indexmap-hashbrown-wave21-census/harness/hb_small/)
reproduces 18 compiler templates for 103 previously partial IndexMap
destructors. The #8815 registry uses the original compiler bytes for
all 103. Two complete FDEs at 0x5c55760 and 0x5c593b0 are excluded.

| Placement | Fields | Cumulative raw equal bytes |
| --- | ---: | ---: |
| Unlinked compiler bodies | 0 | 22,730 |
| Imports, panic slots and one unique helper | 600 | 25,084 |
| Location pairs and cleanup calls | 334 | 26,302 |

## Location pairs

The predicted locations come from the same
[versioned hashbrown data](../RE-002-node115-hashbrown-wave21-link/)
as the original compiler references. Both locations appear at eight
addresses each. Exclude all measured functions from the reference
search. The nearest outside reference to a raw table descriptor
selects the local copy of each location. All 206 predictions agree.

## Cleanup calls

Fifty-eight calls select the nearest complete compiler layout. For
70 other calls, the enclosing vector cleanup has a relocation to
the same payload function as the parent. Resolve that symbol in
the same compiler member, then read the outside cleanup's call
destination. Multiple copies of that call must agree.

The [report](linked-comparison.json) preserves conflicting helper
variants. In particular, three JSON value drops have a 537-byte
payload where the compiler supplies 169 bytes. In each case the
203-byte vector cleanup selects the right value and bucket pair.
Its reference takes precedence over a shorter bucket adapter.
These helper variants receive no additional coverage.

All 934 displacements shifted by eight, 2,630 alternative
destinations and 26,302 individual bit changes fail. The final
comparison has no masks. The evidence establishes the measured
machine code alone. Concrete application types and the complete
build graph remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-drop-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-indexmap.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/hb_small/Cargo.toml" -p hl_w21_ihb_bin_hb_small \
    --target-dir "$tmp/hb_small" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
