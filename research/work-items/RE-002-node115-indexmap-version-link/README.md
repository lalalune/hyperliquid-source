# RE-002 · IndexMap release evidence and lookups

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static, offline comparison against the [Wave 20 vendored census](../RE-002-node115-wave20-vendored-deps-census/) and the `ad44ac2fb4e44a55188ce134e288f31c3870ca89` registry. No application or whole-crate credit.

## Release evidence

The existing 2.7.1 census records the compiler body hashes before linking. The target vendor paths omit the indexmap version. Compare four independent source lines using nine [published indexmap archives](https://crates.io/crates/indexmap/versions) checked against the crates.io registry checksums in `versions.json`. Each marker uses the line of the relevant expression and the target's column. The columns do not distinguish releases here. The JSON preserves archive and source file digests, upstream revisions, every tested coordinate and all matching dynamic descriptors.

| Release | map.rs get | map.rs get_mut | map/core.rs replace | map/core.rs reserve | Matching lines |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2.7.1, 2.8.0, 2.9.0 | 716 | 774 | 347 | 530 | 0 |
| 2.10.0 | 762 | 820 | 344 | 527 | 4 |
| 2.11.0 | 841 | 899 | 344 | 534 | 1 |
| 2.11.1 through 2.11.4 | 840 | 905 | 344 | 534 | 1 |

[2.10.0 upstream revision](https://github.com/indexmap-rs/indexmap/tree/91dbcc55d2b6be52b7f99929aebb7204a6576189) is the only release in this test with all four coordinates present. The descriptor counts are 5, 3, 7 and 7. The unmodified MIT OR Apache-2.0 source archive is `fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661`. The temporary harness changes only five indexmap dependency pins and the resulting indexmap version and checksum in the lockfile. All harness Rust sources and all other dependencies remain equal. This is evidence of compatible source, with private edits, other releases and the original build graph still open.

## Complete placements

The two 2.10.0 builds yield the same eight complete registered bodies. All eight representative symbol suffixes differ from 2.7.1 while the unlinked body digests and field lists agree. Linking increases raw agreement from 1,986 to 2,241 bytes. All 65 fields are independently placed, shifting by eight gives 65 mismatches and 32 competing descriptor displacements fail. There are no partials or trials. No masks apply at comparison.

* Five 244-byte IndexMapCore lookups use the [outside descriptor groups](../RE-002-node115-hashbrown-raw-link/) after excluding all eight FDEs. Both surrounding outside references to hashbrown line 1886 agree on one group.
* The 734-byte swap removal also uses the unique 316-byte fixed lookup section and a consistent literal argument from the surrounding outside calls. The fixed lookup shape is sufficient to distinguish its only target FDE. The earlier proof of that lookup's relocation fields is unnecessary here.
* The 140-byte and 147-byte get methods each use one of the independently placed lookups, a unique shape for the hash helper and matching bracketing references for the compiled map.rs location at line 762. The compiler alignments, complete FDE extents, raw target body hashes and original unlinked counts are checked. No measured operand selects a destination. Helper inputs outside the eight receive no credit.

## Replay

Use Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Stage all nine source archives listed in `versions.json` in a directory named by `archives`, and the locked Cargo dependencies including indexmap 2.10.0 in the offline cache. Each archive is named `indexmap-VERSION.crate`. The published URL pattern is `https://static.crates.io/crates/indexmap/indexmap-VERSION.crate`. Run from the repository root twice with different temporary directories. Neither executable is run.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-version-link
vd=research/work-items/RE-002-node115-wave20-vendored-deps-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
cp -R "$vd/harness" "$tmp/harness"
sed -i 's/=2.7.1/=2.10.0/' "$tmp"/harness/lib_w20*/Cargo.toml
cargo +1.95.0 update --offline --manifest-path "$tmp/harness/Cargo.toml" -p indexmap --precise 2.10.0
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked -j1 --release \
  --manifest-path "$tmp/harness/Cargo.toml" --target "$target" --target-dir "$tmp/build" \
  -p hl_w20_vd_bin -p hl_w20_vd_binb -p hl_w20_vd_binc -p hl_w20_vd_bing -p hl_w20_vd_binh
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
