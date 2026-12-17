# RE-002 · Folded Wave 13 IndexMapCore insertions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier insertion pairs](../RE-002-node115-indexmap-insert-pairs-link/)
left five 924-byte second-run bodies unresolved. Rebuild their one
shared compiler section from the original
[Wave 13 harness](../RE-002-node115-wave13-monomorph-census/).
Direct placements take raw equality from 4,113 to 4,550 bytes.
All 130 placements reproduce 4,620 bytes without masks.

## Slot aliases

Exclude all five measured FDEs from the
[three-run analysis](../RE-002-node115-indexmap-wave21-core-link/).
Both outside runs have 32 members. The middle run has 27. It leaves
five growth slots. The second complete run confirms all five pairs.

All five growth slots point to 0x43bbf00 and all five corresponding
rehash slots point to 0x3ed9150. The latter helper differs from
the compiler's 1,761-byte variant. Only the callers are measured.

Apply the two direct reserves from the middle run and the established
IndexMap 2.7.1 to 2.10.0 source-coordinate mapping. For each body,
generate the 25 combinations of growth and rehash slots and compare
each **whole candidate digest** against the registered target digest.
Each has a single match. The five growth slots are each used once.
Every match uses the same rehash slot, 0x64e6270. The
[report](linked-comparison.json) retains all 125 digests.

This is a bounded search with the target as an oracle. It leaves
type identity and the original source version ambiguous. All 70
alternate destinations, 130 eight-byte shifts and 4,620 single-bit
changes fail.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-wave13-folded-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w13-indexmap.XXXXXXXX")
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$tmp/registry.json"
wave=research/work-items/RE-002-node115-wave13-monomorph-census
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/harness/Cargo.toml" -p hl_w13_mono_bin \
    --target-dir "$tmp/w13" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

The [offline log](offline.log) records both replays.
