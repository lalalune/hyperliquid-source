# RE-002 · Five adjacent BuildHasher specializations

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [comparison](linked-comparison.json) verifies five complete
FDEs, including the two hashes used in the
[rate growth comparisons](../RE-002-node115-hashbrown-rate-growth-link/).
Their raw compiler sections match 1,468 of 1,524 bytes. The pinned
registry already matches 1,484. All 1,524 bytes now agree without
masks, a gain of 40 against the registry.

| Start | Wave | Compiler | Prior | Linked |
| --- | ---: | ---: | ---: | ---: |
| 0x4e52640 | 4 | 338 | 346 | 352 |
| 0x4e527a0 | 3 | 390 | 390 | 404 |
| 0x4e52940 | 3 | 314 | 314 | 325 |
| 0x4e52a90 | 2 | 97 | 97 | 103 |
| 0x4e52b00 | 13 | 329 | 337 | 340 |

Eight aligned 16-byte SipHash constants each have a unique
destination. The corresponding six writer calls all select
0x4ecead0 as the closest of 16 compatible compiler bodies.
The 103-byte method uses the 56-byte FoldHash global seed
storage. The [independent seed analysis](../RE-002-node115-hashbrown-seed-link/)
binds its slot at 0x64dfa78. The closest of four compatible
127-byte functions is 0x4e623a0. Both selected callees are
already exact in the registry. Neither contributes to this count.

The replay reconstructs the original [peer placements](../RE-002-i3929-sysroot-peer-relocations/),
including the two rejected writer predictions. The new predictions
use distance to the actual caller. They replace those two choices
while retaining all four earlier vector bindings. All 16 shifted
fields, 94 alternative destinations and 1,524 single-bit changes
fail. This result does not identify the private key types or
establish equivalence outside the measured functions.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The first three compiler members and FoldHash
storage come from the independent roots in the
[external slot replay](../RE-002-node115-thinlto-external-slots-link/).
The [offline log](offline.log) covers two separate pairs of builds.
No captured executable ran.

```sh
set -e
p=research/work-items/RE-002-node115-hashbrown-rate-hashes-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
target=x86_64-unknown-linux-gnu
wave=research/work-items/RE-002-node115-wave13-monomorph-census
for dir in work/target/thinlto-surge work/w4/clean59; do
    tmp=$(mktemp -d "$PWD/work/rate-hashes.XXXXXXXX")
    git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
      --manifest-path "$wave/harness/Cargo.toml" -p hl_w13_mono_bin --target-dir "$tmp/w13" -j 2
    python3 -B "$p/rebuild.py" "$tmp/registry.json" "$dir/$target/release/deps" "$tmp/w13/$target/release/deps"
done
```
