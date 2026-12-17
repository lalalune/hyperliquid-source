# RE-002 · Wave 21 IndexMap insertion wrappers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All eleven distinct 27- or 29-field IndexMap insert_full templates
with only one Wave 21 occurrence match their entire FDE. The #8815
registry uses the original [mix compiler bodies](../RE-002-node115-indexmap-hashbrown-wave21-census/harness/mix/).
Placing 315 fields raises equality from 11,827 to 13,057 of 13,057
bytes. Imports, panic references, locations and vectors account
for 12,865 equal bytes before the outside call placements.

## Selecting the 11 slot pairs

Exclude all eleven callers before independently repeating the
[three-run analysis](../RE-002-node115-indexmap-wave21-core-link/).
The first group orders 32 pairs with a single gap in its 33-slot
sequence. The third group has 22 remaining pairs. Each uses a
raw vector growth slot immediately followed by a rehash slot.
Matching adjacent pairs gives eleven remaining layouts.

Five have a unique element width among those pairs. Two have
32-byte entries. One of these references a 1,954-byte compiler
rehash with a single compatible FDE, identifying the gap in the
first group. The other uses the remaining 32-byte pair.

Two pairs each remain for widths 48 and 64. Ranking by body length
fails for the 64-byte entries. The [report](linked-comparison.json)
retains those rejected assignments. Instead, count common instructions
between each compiler wrapper and each first-group caller. Each
instruction contributes its mnemonic and operands, with multiplicity.
The selection excludes calls, jumps and RIP-relative operands. Final
comparison includes all of them.

| Wrapper | Width | Higher overlap | Other | Rehash slot |
| --- | ---: | ---: | ---: | --- |
| 0x4eef140 | 48 | 40 | 39 | 0x64e6230 |
| 0x4eefaf0 | 48 | 40 | 39 | 0x64e62b0 |
| 0x4eec360 | 64 | 56 | 54 | 0x64e62d0 |
| 0x4eeffd0 | 64 | 42 | 40 | 0x64e63f0 |

The margins are small. These are tested placements, without a
claim of unique generic type identity. Other third-group wrappers
supply the two hash callees at 0x4ecead0 and 0x4ef4560. The report
keeps mismatching helper variants, including compiler hash bodies
of 355 and 388 bytes where the outside function spans 363 bytes.
Source line correspondences follow the
[version survey](../RE-002-node115-indexmap-version-link/).

All 302 alternate destinations, 315 individual displacement shifts
and 13,057 single-bit changes fail. The final comparison has no mask.
The 11 other Wave 21 map insertions are outside this result. The
original build graph and complete helper equivalence remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-map-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-indexmap-map.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" -p hl_w21_ihb_bin_mix \
    -p hl_w21_ihb_bin_mix_a -p hl_w21_ihb_bin_mix_h -p hl_w21_ihb_bin_mix_k \
    -p hl_w21_ihb_bin_mix_l -p hl_w21_ihb_bin_mix_p -p hl_w21_ihb_bin_mix_y \
    --target-dir "$tmp/mix" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
