#!/usr/bin/env bash
set -euo pipefail
out=$(realpath -m "${1:?pass a fresh build root under work}")
p=research/work-items
cpu=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export RUSTFLAGS='-C save-temps'
mkdir -p "$out"
direct() {
  local key=$1 crate=$2 src=$3
  mkdir -p "$out/$key"
  rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps --crate-name "$crate" "$p/$src" -o "$out/$key/$crate"
}
census() {
 CARGO_TARGET_DIR="$out/census" cargo +1.95.0 build --locked --offline -j2 --release --target "$cpu" --manifest-path "$p/RE-001-node115-first-party-$1-census/${2:-harness}/Cargo.toml"
}
direct e1 stream_e1_thinlto RE-006-node115-stream-e1-thinlto-byte-matches/main.rs
census serialize
jem=("$out"/census/$cpu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
test "${#jem[@]}" = 1
rustc +1.95.0 --edition=2021 --crate-type=lib -C opt-level=3 --emit=obj -o "$out/clock.o" "$p/RE-006-book-readers-31f1170/clock.rs"
for key in state/b wires; do
  flags=()
  if [[ $key == wires ]]; then flags=(--bin deps_content_bin); fi
  CARGO_TARGET_DIR="$out/book" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc --manifest-path "$p/RE-008-fam-a-order-decoders/$key/Cargo.toml" --release --locked --offline -j2 --target "$cpu" "${flags[@]}" -- -Clink-arg="${jem[0]}" -Clink-arg="$out/clock.o"
done
direct debug fp_debug_w1 RE-001-node115-first-party-debug-wave1-census/main.rs

rustc +1.95.0 --edition=2021 --crate-type=rlib --crate-name=node115_first_party_byte_census -C opt-level=3 -C overflow-checks=yes --emit=obj src/node115-first-party-byte-census/src/lib.rs -o "$out/byte-census.o"
RUSTFLAGS='' cargo +1.95.0 rustc -j2 --manifest-path "$p"/RE-006-i3915-crossed-book-format/Cargo.toml --release --offline --locked --target-dir "$out/cross" -- --emit=obj -C relocation-model=pie -C symbol-mangling-version=v0
common=(rustc +1.95.0 --edition 2024 -Copt-level=3 -Coverflow-checks=yes)
mkdir -p "$out/rows"
"${common[@]}" -Crelocation-model=pie --crate-type=rlib -Cembed-bitcode=yes --out-dir "$out/rows" "$p"/RE-006-i3915-trailing-text/amount.rs
for key in perp-rows/trailing perp-rows/slab perp-rows/trigger perp-rows/mapped slab-row/slab; do
 group=${key%/*}
 name=${key#*/}
 mkdir -p "$out/rows/$group"
 extra=()
 if [[ "$name" == trigger || "$name" == trailing ]]; then extra=(--extern "amount=$out/rows/libamount.rlib"); fi
 "${common[@]}" -Crelocation-model=pic --crate-type=staticlib -Ccodegen-units=4 -Clto=thin -Csave-temps "${extra[@]}" --out-dir "$out/rows/$group" "$p"/RE-006-i3915-"$key".rs
done
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR="$out/book" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc --release --locked --offline -j2 --target "$cpu" --manifest-path "$p"/RE-008-alt-book-user-state-decoders/harness/b/Cargo.toml -- -Clinker=true
for key in serde-wave4 serde-wave2 serde-thinlto debug-wave2; do
 d=${key%/*}; h=harness
 if [[ $key == */* ]]; then h=${key#*/}; fi
 CARGO_TARGET_DIR="$out/census" cargo +1.95.0 build --locked --offline -j2 --release --target "$cpu" --manifest-path "$p/RE-001-node115-first-party-$d-census/$h/Cargo.toml"
done
export JEMALLOC_OVERRIDE="${jem[0]}"
CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build -j2 --release --offline --locked --target "$cpu" --manifest-path "$p"/RE-004-i3908-p02g-order-core-pretty/harness/Cargo.toml
CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build -j2 --release --offline --locked --target "$cpu" --manifest-path "$p"/RE-006-node115-orderbook-fde-wave3/harness/Cargo.toml

export RUSTFLAGS='-C save-temps'
CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 rustc --release --offline --locked -j2 --manifest-path "$p"/RE-006-node115-orderbook-twap-writers/harness/Cargo.toml --bin named -- -Ccodegen-units=32
CARGO_TARGET_DIR="$out/vendors" RUSTFLAGS="-C save-temps -C codegen-units=16" cargo +1.95.0 build -j2 --release --offline --locked --manifest-path "$p"/RE-006-node115-orderbook-fde-wave4/harness/Cargo.toml
CARGO_TARGET_DIR="$out/vendors" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j2 --release --offline --locked --manifest-path "$p"/RE-004-node115-order-record-writers/harness/Cargo.toml
CARGO_TARGET_DIR="$out/vendors" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build -j2 --release --offline --locked --manifest-path "$p"/RE-008-alt-userdata-reader-p02/harness/Cargo.toml
CARGO_TARGET_DIR="$out/book" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc --manifest-path "$p"/RE-008-fam-a-order-decoders/state/b/Cargo.toml --features second --release --locked --offline -j2 --target "$cpu" -- -Clink-arg="${jem[0]}" -Clink-arg="$out/clock.o"
for key in serialize-wave2 serialize-wave3 serialize-wave4 ws-thinlto-wave1; do
 CARGO_TARGET_DIR="$out/census2" cargo +1.95.0 build --locked --offline -j2 --release --target "$cpu" --manifest-path "$p/RE-001-node115-first-party-$key-census/harness/Cargo.toml"
done
CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build -j2 --release --offline --locked --target "$cpu" --manifest-path "$p"/RE-006-node115-order-kind-name/harness/Cargo.toml
# The projections use the same crate and Cargo.lock as the integrated order book.
RUSTFLAGS='' CARGO_TARGET_DIR="$out/anchors" cargo +1.95.0 build --locked --offline -j2 --release --manifest-path src/node115-orderbook/Cargo.toml
rustc +1.95.0 --edition=2024 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=yes \
    --extern node115_orderbook="$out/anchors/release/libnode115_orderbook.rlib" -L "dependency=$out/anchors/release/deps" \
    "$p/RE-006-i3915-rodata/anchors.rs" -o "$out/anchors.o"
export RUSTFLAGS='-C save-temps'
for key in harness_main harness_aliases; do
 CARGO_TARGET_DIR="$out/ser3" cargo +1.95.0 build --offline --locked -j2 --release --target "$cpu" --manifest-path "$p/RE-001-node115-first-party-serde-wave3-census/$key/Cargo.toml"
done
mkdir -p "$out/mid"
rustc +1.95.0 --edition 2024 "$p/RE-006-i3915-mid-builders/mid.rs" --crate-type rlib \
    -Ccodegen-units=256 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie \
    -Csave-temps -Cllvm-args=-inline-threshold=250 --out-dir "$out/mid"
# Reuse the checked-in reply compilers, with the LLVM thread count capped at two.
RUSTFLAGS='' bash "$p/RE-001-node115-trade-dir-override/build.sh" "$out/replies"
fill="$p/RE-001-node115-fill-compact/build.sh"
RUSTFLAGS='' bash -c "$(sed 's/-threads=3/-threads=2/' "$fill")" "$fill" "$out/replies"
CARGO_TARGET_DIR="$out/vendors" cargo +1.95.0 build -j2 --release --offline --locked --target "$cpu" --manifest-path "$p"/RE-006-node115-orderbook-serde-types/harness/Cargo.toml
