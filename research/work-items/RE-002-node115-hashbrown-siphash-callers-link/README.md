# RE-002 · Ten SipHash callers across five compiler templates

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [comparison](linked-comparison.json) extends the
[rate hash analysis](../RE-002-node115-hashbrown-rate-hashes-link/)
to ten other BuildHasher methods in Waves 2, 4 and 13. The
[compiler code](compiler-code.bin) matches 4,144 of 4,288 bytes.
The registry had 4,192 matches after six earlier partial placements.
All 4,288 bytes now agree without masks, adding 96.

Each caller has two aligned vectors and one, two or five calls
to a single 471-byte writer. The compiler body admits 16 writer
locations. Selecting the closest to each caller predicts all
27 transfers. Each chosen writer is independently exact in the
pinned registry. This inference depends on layout and need not
hold for a different binary.

| Caller starts | Writer |
| --- | --- |
| 0x14672b0 | 0x14670d0 |
| 0x156b510, 0x156b770, 0x156b8d0 | 0x15709f0 |
| 0x1726f20 | 0x172d450 |
| 0x2ac96f0, 0x2ac9850, 0x2ac9ab0 | 0x2b41610 |
| 0x4744330, 0x4744490 | 0x4744980 |

All six earlier [peer placements](../RE-002-i3929-sysroot-peer-relocations/)
are reconstructed, including each rejected writer prediction,
intermediate digest and mismatch list. All 47 shifted operands,
405 alternative destinations and 4,288 single-bit mutations
fail. These comparisons leave upstream type identity and
whole-library equivalence open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. The three ThinLTO compiler members come from the independent roots in the
[external slot replay](../RE-002-node115-thinlto-external-slots-link/).
The [offline log](offline.log) covers two separate pairs of builds.
No captured executable ran.

```sh
set -e
p=research/work-items/RE-002-node115-hashbrown-siphash-callers-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
target=x86_64-unknown-linux-gnu
wave=research/work-items/RE-002-node115-wave13-monomorph-census
for dir in work/target/thinlto-surge work/w4/clean59; do
    tmp=$(mktemp -d "$PWD/work/siphash.XXXXXXXX")
    git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
      --manifest-path "$wave/harness/Cargo.toml" -p hl_w13_mono_bin --target-dir "$tmp/w13" -j 2
    python3 -B "$p/rebuild.py" "$tmp/registry.json" "$dir/$target/release/deps" "$tmp/w13/$target/release/deps"
done
```
