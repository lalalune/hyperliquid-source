# RE-002 · Wave 21 paired IndexMapCore insertions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Seven templates from the [mix harness](../RE-002-node115-indexmap-hashbrown-wave21-census/harness/mix/)
each have two complete 26-field insertions. These are all fourteen
such IndexMapCore functions. The compiler bytes still match the
#8815 registry. Raw equality rises from 12,429 to 13,866 of 13,866
bytes. Import slots and source locations alone account for 13,656.

## Outside evidence

Exclude all fourteen callers before finding the three
[insertion groups](../RE-002-node115-indexmap-insert-link/).
Their reserve call pairs and source location groups identify 25,
25 and 32 outside insertions respectively. The third group supplies
32 distinct adjacent grow and rehash slot pairs. Order these pairs
by address and the first group by caller address. Adding seven
measured positions to the first group preserves every one of its
25 known slot assignments.

The second group has one copy of each measured template. The grow
slots transfer unchanged. Rehash slots in this group can alias.
The 32-byte layouts use separate slots for growth and one shared
rehash slot. Neither 32-byte variant remains outside in the second
group. The first-caller hypothesis picks 0x64e6360 and fails twice.
The lower compatible slot 0x64e6210 matches both. The
[report](linked-comparison.json) explicitly retains that failed
prediction. Both slots point to 0x3edd130 so the two layouts alone
cannot establish the linker's selection rule.

| First | Second | Width | Grow | First rehash | Second rehash |
| --- | --- | ---: | --- | --- | --- |
| 0x26ec9f0 | 0x3ecec50 | 32 | 0x64e6208 | 0x64e6210 | 0x64e6210 |
| 0x26ed2f0 | 0x3ed1dc0 | 48 | 0x64e6228 | 0x64e6230 | 0x64e6230 |
| 0x26ee720 | 0x3ed0850 | 96 | 0x64e6278 | 0x64e6280 | 0x64e6280 |
| 0x26ef3f0 | 0x3ecb060 | 48 | 0x64e62a8 | 0x64e62b0 | 0x64e62b0 |
| 0x26f1f50 | 0x3ecc9a0 | 72 | 0x64e6348 | 0x64e6350 | 0x64e6350 |
| 0x26f2360 | 0x3ecb840 | 32 | 0x64e6358 | 0x64e6360 | 0x64e6210 |
| 0x26f4f20 | 0x3eca380 | 64 | 0x64e63e8 | 0x64e63f0 | 0x64e63f0 |

Both reserve layout arguments match each outside growth helper.
The compiled grow helper has 43 bytes and the corresponding
outside helper has 100. The 1,954 and 1,970-byte rehash variants
likewise differ from the 1,953 and 1,969-byte outside helpers.
These functions receive no new coverage. Source locations use the
[public source line survey](../RE-002-node115-indexmap-version-link/)
to map lines 347 and 530 of 2.7.1 to 344 and 527 of 2.10.0.
This leaves the original dependency version unresolved.

All 952 alternate destinations, 364 shifts by eight and 13,866
individual bit mutations fail. The final comparison has no masks.
The eight extra-cleanup IndexMapCore cases are outside this cohort.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-core-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-indexmap-core.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" -p hl_w21_ihb_bin_mix_s \
    -p hl_w21_ihb_bin_mix_u -p hl_w21_ihb_bin_mix_x --target-dir "$tmp/mix" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
