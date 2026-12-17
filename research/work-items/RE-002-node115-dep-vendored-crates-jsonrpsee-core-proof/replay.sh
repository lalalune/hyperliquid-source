#!/bin/bash
set -eu
packet=$(dirname "$0")
build=work/jbuild
mkdir -p "$build/src"
h=research/work-items/RE-002-i3929-jsonrpsee-itoa-census/harness
cp "$h"/Cargo.{toml,lock} "$build/"
cp "$h/src/lib.rs" "$packet/main.rs" "$build/src/"
echo "4d706a5820697f1b2a95326828da1af1402a46b0804db1fba01514e2da60c942  $build/Cargo.lock" | sha256sum -c -
rustc +1.95.0 --version
(cd "$build" && RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --release --offline --locked --target x86_64-unknown-linux-gnu)
dir=$build/target/x86_64-unknown-linux-gnu/release
"$dir/hl_jritoa_probe"
obj=$(nm -A "$dir"/deps/hl_jritoa_probe-*.jsonrpsee_core-*.o | awk '/ T .*BatchResponseBuilder6append/{split($1,a,":"); print a[1]}')
python3 "$packet/verify.py" "$obj"
