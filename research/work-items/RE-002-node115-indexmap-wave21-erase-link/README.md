# RE-002 · Wave 21 IndexMap lookups and swap removals

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Fourteen previously partial FDEs from the [Wave 21 census](../RE-002-node115-indexmap-hashbrown-wave21-census/)
have 4,810 equal raw bytes. Direct transfers raise the count to 5,050.
All 123 placements reproduce the full 5,298 bytes. No masks remain.

## Entry widths and removal targets

The four 235-byte `swap_remove_entry` wrappers have identical compiler
bytes. Their compiler's 465-byte finish variant has no matching FDE.
The four independently compiled finish methods give widths of 40, 48,
72 and 112 bytes from the actual indexing instructions. The callers
of the wrappers establish which width reaches each call.

* The 40- and 48-byte layouts have preceding address arithmetic.
* In 0x4483bb0 two stack locations serve as inputs to both insertion
  and removal. The arithmetic following the insertions distinguishes
  the 72- and 112-byte layouts. The latter insertion has two matching
  cleanup calls that select the 112-byte finish cleanup.

At 0x4715f30, two earlier calls from the same outside function select
a 363-byte hash variant. At 0x3ed5ab0, two candidate 300-byte lookups
match. The nearest one serves another full swap removal. Assigning
the remaining lookup succeeds. The [report](linked-comparison.json)
records both choices. No unmatched helper receives coverage.

## Source locations and checks

Most locations use the closest copy to an outside raw table reference.
That rule failed on all twelve locations of the four identical wrappers.
For each of those three source coordinates exactly one copy has no
other references in the outside scan. All twelve predictions from
this set agree. The report preserves the other candidates and the
rejected nearest locations.

All 354 alternative destinations, 123 eight-byte shifts and 5,298
individual bit changes fail. The evidence covers the measured code
alone. Concrete application types and full linkage remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave21-erase-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/wave21-erase.XXXXXXXX")
git show 2049bc1c05269b34d61cfe7ca904ba3a111aba79:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-indexmap-hashbrown-wave21-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/mix/Cargo.toml" \
    -p hl_w21_ihb_bin_mix_s -p hl_w21_ihb_bin_mix_t -p hl_w21_ihb_bin_mix_u -p hl_w21_ihb_bin_mix_v \
    --target-dir "$tmp/mix" -j 2
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/hb_mid/Cargo.toml" \
    -p hl_w21_ihb_bin_hb_mid_x \
    --target-dir "$tmp/hb_mid" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$wave" "$tmp"
```

The [offline log](offline.log) records both replays.
