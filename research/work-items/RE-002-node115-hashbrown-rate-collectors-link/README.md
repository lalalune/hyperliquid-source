# RE-002 · IP and 20-byte rate-limit collectors

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rate-bucket reconstruction](../RE-012-node115-rate-buckets/)
identified the two reset paths, their table lookups and discarded
vectors of optional three-reference rows. Its retained IP collector
was 465 bytes against 1,414. Its 20-byte collector was 1,230
against 1,249. The [comparison](linked-comparison.json) rechecks
both earlier negative records and their compiler hashes.

The [independent Rust probe](collect_rows.rs) keeps the usage map
at the observed +0x128 and the pair of 64-bit counters in each
usage row. Its two iterator specializations look up each limit by
key and immediately release the temporary vector. The 20-byte
key contributes a single unprefixed write. An inline hint on this
hash implementation produces the same 325-byte hash template as
the [independent placement](../RE-002-node115-hashbrown-rate-hashes-link/).
The standard IpAddr key produces the corresponding 404-byte
template. Both collectors have unique matches outside their
compiler relocations.

| FDE | Compiler | Direct placements | Linked |
| --- | ---: | ---: | ---: |
| 0x5b6e420 | 1,222 | 1,245 | 1,249 |
| 0x5b98500 | 1,387 | 1,410 | 1,414 |

The four key calls and ten imports select 14 fields directly.
Each remaining call has 35 compatible reserve helpers. Exactly
one complete candidate per collector agrees with its target.
Both select the independently exact RawVecInner method at
0x5963a10. All 16 operand shifts, 68 wrong destinations and
2,663 single-bit mutations fail. The final equality uses no
masks. Trial selection depends on the target digest. Vector
collection alone does not establish reset behavior, private key
identity or whole-library equivalence.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-rate-collectors-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
P=research/work-items/RE-012-node115-tcp-reports
cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --release --offline --locked -j 2
deps="$tmp/build/release/deps"
mkdir -p "$tmp/probe"
rustc +1.95.0 --edition=2024 --crate-name collect_rows -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
  --extern tikv_jemallocator="$deps/libtikv_jemallocator-116b970f0d36f4db.rlib" -L dependency="$deps" \
  --out-dir "$tmp/probe" "$packet/collect_rows.rs" -Ccodegen-units=16
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/probe"
```
