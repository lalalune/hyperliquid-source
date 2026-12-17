# RE-002 · IndexMap bucket lookups and panic sites

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Four complete FDEs improve from 1,070 to 1,198 equal bytes. This places
16 source locations and 16 GOT fields and keeps the original
[Wave 3](../RE-002-node115-thinlto-wave3-census/) and
[Wave 8](../RE-002-node115-rust-vendor-wave8-census/) IDs.

| Start | Bytes | Rebuilt method | Bucket layout |
| --- | ---: | --- | --- |
| 0x26f5ae0 | 290 | get_index_of | 56 bytes |
| 0x3ed2380 | 290 | get_index_of | 32 bytes |
| 0x3ed26e0 | 290 | get_index_of | 96 bytes |
| 0x3ed64a0 | 328 | entry | separate 2.10.0 object |

## Compiler and ELF evidence

The [independent harness](harness/src/main.rs) uses a 20-byte key and three
different payloads. IndexMap 2.5.0 and hashbrown 0.14.5 reproduce the
three 290-byte compiler sections, including the offsets of all eight
relocations per section. The IndexMap 2.10.0 library C build reproduces
the 328-byte section. None of the original Rust types are established.

The [comparison](linked-comparison.json) records the archive digests,
line correspondences, disjoint references and negative controls. Public
source expressions give a reproducible way to transfer the older probe's
panic locations to the 2.10.0 and 0.15.2 descriptor profile.

| File | Earlier line | Later line | Column |
| --- | ---: | ---: | ---: |
| IndexMap map/core.rs | 45 | 59 | 35 |
| hashbrown raw/mod.rs | 182 | 88 | 9 |
| hashbrown raw/mod.rs | 183 | 89 | 9 |
| hashbrown raw/mod.rs | 2190 | 1886 | 29 |

The last expression occurs twice in each version. Extending the source
comparison through the return value distinguishes lookup from insertion.
The alternative at line 1677 fails for all four FDEs. After excluding the
four FDEs, the two bracketing references to line 1886 agree on a single
descriptor for each. The connected component gives the other three
locations. Compiled panic helpers supply the GOT slots separately.

The final comparisons have no masks. All 120 other assignments and all
32 eight-byte shifts fail. Flipping one bit at each offset separately
fails 1,198 times. The [field report](partial-comparison.json) has no
unplaced fields. Version identity remains open. A matched method under
one public version and shifted source locations under another do not
identify a complete package build.

## Offline replay

Follow the [IndexMap version procedure](../RE-002-node115-indexmap-version-link/README.md#replay)
through the locked build, retaining its shell variables. Use Rust 1.95.0,
Python 3.14, Capstone 5.0.7 and pyelftools 0.33. Set `cache` to the Cargo
archive directory containing the two hashbrown releases and IndexMap
2.5.0. The 2.10.0 archive comes from the version procedure. Repeat with
a fresh root. No node or probe binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-bucket-sites-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
git show e71dd376b1d38126b8a03d2f9667946e2cb9970a:research/byte-windows.json > "$tmp/map-registry.json"
deps="$tmp/build/$target/release/deps"
CARGO_TARGET_DIR="$tmp/buckets" RUSTFLAGS='-C save-temps' cargo +1.95.0 build \
  --offline --locked --target "$target" --release --manifest-path "$packet/harness/Cargo.toml"
python3 -B "$packet/rebuild.py" "$tmp/map-registry.json" "$vd" "$tmp/harness" "$archives" "$deps" \
  "$tmp/buckets/$target/release/deps" "$cache"
```

The [offline log](offline.log) records both builds' results.
