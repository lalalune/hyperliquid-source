#!/bin/bash
# Use the already prepared probe tree after build.sh, fresh or repeated.
set -eu
packet=$(realpath "$(dirname "$0")")
out=$(realpath "$1")
cd "$out/probe"
cp "$packet/diag.rs" node/src/
# Expand the opaque Err fixture to keep the two payload serializers separate.
sed -i '/    name: String,/a\    data2: String, msg:String, error:Vec<u64>, state:String,
        /^impl Serialize for Payload {/{n;s/inline(never)/inline/;}
        /^pub struct Status(StatusInner);/,/^}/d
        s/struct StatusInner/struct Status/' node/src/diag.rs
compile() {
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build -j3 --release --offline --locked >&2
}
compile
mkdir "$out/result"
cp "$out"/target/release/deps/hl-*.node-*.o "$out/result/"
# Change the niche by introducing more bool fields in the Ok record.
sed -i '/    b: bool,/a\    b2: bool, b3: bool, b4: bool, b5: bool,' node/src/diag.rs
compile
