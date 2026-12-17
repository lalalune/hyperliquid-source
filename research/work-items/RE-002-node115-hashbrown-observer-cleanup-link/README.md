# RE-002 · Inlined option checks in Observer cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [bucket-run comparison](../RE-001-node115-foundation-bucket-run/)
left 0x4c331e0 and 0x51c4410 open at 144 versus 188 bytes.
The [probe](cleanup.rs) takes a pointer to the standard destructor
of that replay's Observer. This reproduces the nine 144-byte
[copies](../RE-002-node115-hashbrown-timing-growth-link/).
Retaining a pointer to the DailyLiner destructor too causes
LLVM to inline the two option tests at +0x98 and +0x148.
This produces fourteen matching 188-byte FDEs, including both
open cases. The local stream helper remains 419 bytes and
receives no credit.

All fourteen compiler members place the allocator three times,
the unwind import once and panic_in_cleanup once. The three
remaining calls share one stream destination per FDE. We
identify 18 separate 161-, 163- and 360-byte FDEs with the
same registration slot as the ten independent option helpers,
the expected stream and registration offsets and allocator
calls. The nearest compatible FDE predicts all three edges.
The placement hypothesis passes complete byte comparison at
every site. The actual stream bodies and the first-party
observer implementation remain outside this result.

The [report](linked-comparison.json) records 2,216 equal
compiler bytes, 2,471 after unique placements and 2,632 of
2,632 after linking. All 112 shifted operands, 714 alternative
destinations and 2,632 one-bit changes fail. Only Rust core
drop glue is counted. This establishes bounded body equality,
with no masks or whole-component claim.

## Offline replay

Use Rust 1.95.0, Python 3.14, Capstone 5.0.7 and pyelftools 0.33.
Repeat this block in two independent directories. The [offline
log](offline.log) records both runs. The local library path
changes crate metadata and whole-object hashes. The compiler
sections, references and complete linked comparisons reproduce.
No probe or captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-observer-cleanup-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/observer.XXXXXXXX")
base=d27d6fa9fd02259048b56994b9d67cc6263ff55c
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
P=research/work-items/RE-012-node115-tcp-reports
G=research/work-items/RE-001-node115-foundation-bucket-run
O=research/work-items/RE-001-node115-foundation-occurrences
mkdir -p "$tmp/input"
git archive "$base" src "$P" "$G" "$O" | tar -C "$tmp/input" -xf -
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
for project in "$P" "$O"; do
  cargo +1.95.0 build --manifest-path "$tmp/input/$project/Cargo.toml" --release --offline --locked -j 2
done
deps="$tmp/build/release/deps"
(cd "$tmp/input" && bash "$G/build.sh" "$tmp/buckets" "$deps" "$deps")
for mode in indirect direct; do
  out="$tmp/buckets/$mode"
  mkdir -p "$out"
  rustc +1.95.0 --edition=2024 --crate-name cleanup -C opt-level=3 -C overflow-checks=yes -C lto=thin \
    --extern node115_base="$(echo "$deps"/libnode115_base-*.rlib)" \
    --extern guardenv="$tmp/buckets/standard/libguardenv.rlib" \
    --extern tikv_jemallocator="$deps/libtikv_jemallocator-116b970f0d36f4db.rlib" -L dependency="$deps" \
    --out-dir "$out" "$packet/cleanup.rs" -Ccodegen-units=16 --cfg "$mode" --emit=obj
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/buckets"
```
