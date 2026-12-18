set -eu
s=research/work-items/RE-001-node115-first-party-serialize-census/harness
q=research/work-items/RE-008-fam-a-order-decoders/wires
for i in a b; do
  d="$PWD/work/book-$i"
  CARGO_TARGET_DIR="$d/allocator" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    -j 5 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  rustc +1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 --emit=obj -o "$d/clock.o" research/work-items/RE-006-book-readers-31f1170/clock.rs
  CARGO_TARGET_DIR="$PWD/work/wires-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --bin deps_content_bin --manifest-path "$q/Cargo.toml" \
    --release --locked --offline -j 5 --target x86_64-unknown-linux-gnu -- \
    -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
