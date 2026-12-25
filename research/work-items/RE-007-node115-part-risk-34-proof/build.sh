#!/bin/bash
set -eu
s=src/node115-risk-book-counter
d=work/r34proof
rustc +1.95.0 -V
cargo +1.95.0 test -q --offline --locked --release -j2 --manifest-path "$s/Cargo.toml" --target-dir "$d"
# Isolate the producer and consumer to retain the cross-unit ABI.
flags=(--edition=2021 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes -L dependency="$d/release/deps")
deps=("$d"/release/deps/libindexmap-*.rlib)
test "${#deps[@]}" = 1
rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name counter --extern indexmap="${deps[0]}" "$s/src/main.rs" --emit=link="$d/libcounter.rlib",obj="$d/counter.o"
cat >"$d/reader.rs" <<'RS'
pub use counter::{counter_quote, Book, Code, Ctx};
#[path="../../src/node115-risk-book-counter/src/pair.rs"]
pub mod pair;
RS
rustc +1.95.0 "${flags[@]}" --crate-type lib --extern counter="$d/libcounter.rlib" "$d/reader.rs" --emit=obj="$d/pair.o"
