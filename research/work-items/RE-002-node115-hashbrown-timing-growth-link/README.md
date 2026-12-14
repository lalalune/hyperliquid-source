# RE-002 · Timing table growth and observer cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[Transport evidence](../RE-012-node115-lz4-timing/) identifies
the direction and port fields and both calls to 0x4767440.
[Observer evidence](../RE-001-node115-foundation-bucket-run/)
gives the 608-byte value, name at +40, two collection fields
at +64 and +96 and daily streams at +152 and +328.
The [Rust probe](timing.rs) uses this layout. The pair puts
the value at +8 with a total stride of 616. It uses ordinary
HashMap operations and the reconstructed DailyLiner type.
Padding and opaque counters do not assert private field types.

The prior growth method was 1,614 bytes against 2,811.
Removing one extra table specialization from this probe produces
a 2,865-byte control. Keeping it gives the sole compatible
2,811-byte FDE. The [comparison](linked-comparison.json) checks
the earlier mismatch, the six original cleanup members, the
three previous partial placements and their rejected trials.
The shared compiler sections have these totals.

| Method | FDEs | Unlinked equal | After unique placements | Final equal |
| --- | ---: | ---: | ---: | ---: |
| RawTable::reserve_rehash at 0x47649a0 | 1 | 2,735 | 2,799 | 2,811 |
| FnOnce::call_once at 0x47634d0 | 1 | 7 | 7 | 9 |
| core::ptr::drop_in_place | 9 | 1,068 | 1,248 | 1,296 |
| Total | 11 | 3,810 | 4,054 | 4,116 |

Two adjacent [growth methods](../RE-002-node115-hashbrown-tcp-keys-link/)
identify shared unwind guards. The independently linked
[hash method](../RE-002-node115-hashbrown-transport-inserts-link/)
checks the 376-byte specialization and both of its uses.
The closest of two compatible adapters adds eight to the
pointer. Its nearest matching destructor is 0x47637b0, also
the closest to that adapter of nine compatible Rust cleanup bodies.

The generated drop glue frees the three allocations and calls
a stream cleanup on both normal and unwind paths. Ten separate
helper FDEs have the stream and registration offsets, shared
registration call, allocator calls and one of two call layouts
(182 or 369 bytes). The nearest one to each destructor is used
at all three sites. The 469-byte local stream cleanup has no
body credit. Proximity is a placement hypothesis checked by
complete equality. No measured displacement supplies a linker
input. All 93 shifted fields, 274 alternative destinations and
4,116 one-bit modifications fail. The final comparison uses
no masks.

The six earlier observer cleanups keep their rust-core ownership.
New rust-core windows are 0x154f4c0, 0x16e6f60, 0x47637b0 and
the adapter. Growth keeps rust-std. The first-party timer,
observer operations and daily stream implementation are separate.
No whole-library or source identity follows from these matches.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and pyelftools
0.33. Repeat the block in two empty directories. The local
dependency build includes source paths in crate identities,
so complete object hashes differ between roots. Both actual
hashes appear in the [offline log](offline.log). Only the
DailyLiner helper symbol's trailing Rust hash is dropped from
its descriptive name. All selected section bytes, symbols,
references, comparisons and linked bytes reproduce. Neither
the probe nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-timing-growth-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/timing-growth.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json >"$tmp/registry.json"
P=research/work-items/RE-012-node115-tcp-reports
mkdir -p "$tmp/input"
git archive d27d6fa9fd02259048b56994b9d67cc6263ff55c src "$P" | tar -C "$tmp/input" -xf -
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
cargo +1.95.0 build --manifest-path "$tmp/input/$P/Cargo.toml" --release --offline --locked -j 2 > "$tmp/build.log" 2>&1
deps="$tmp/build/release/deps"
for mode in shared fewer_tables;do
  mkdir -p "$tmp/probe/$mode"
  rustc +1.95.0 --edition=2024 --crate-name timing -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps \
    --extern node115_base="$(echo "$deps"/libnode115_base-*.rlib)" \
    --extern tikv_jemallocator="$deps/libtikv_jemallocator-116b970f0d36f4db.rlib" -L dependency="$deps" \
    --out-dir "$tmp/probe/$mode" "$packet/timing.rs" -Ccodegen-units=16 --cfg "$mode"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/probe"
```
