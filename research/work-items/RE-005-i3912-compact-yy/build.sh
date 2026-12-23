#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$1
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
cp -R src/node-runtime/vendor/serde-1.0.229 "$out/serde"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' \
    -e 's|../../../src/node-runtime/vendor/serde-1.0.229|../serde|' "$out/harness/Cargo.toml"
cp "$p/yy.rs" "$out/harness/src/bin/"
sed -i '10s/inline/inline(always)/;53s/inline/inline(always)/' "$out/core/src/ser/impls.rs"
j="$out/json/src/ser.rs"
sed -i -e '65,1490s/W: io::Write/W: ProbeOutput/' -e '2179,2200s/W: io::Write/W: ProbeOutput/' \
    -e '191s/format_escaped_str(\&mut self.writer, /self.writer.emit_string(/' \
    -e '141b yes' -e '189b yes' -e '213b yes' -e '224b yes' -e '490b yes' -e '514b yes' \
    -e '537b yes' -e '545b yes' -e '589b yes' -e '619b yes' -e '645b yes' -e '737b yes' \
    -e '1654b yes' -e '691s/inline/inline(never)/' -e '2069i\#[inline(always)]' \
    -e b -e :yes -e 's/inline/inline(always)/' "$j"
sed -i "226i\        impl crate::ser::ProbeOutput for \&mut WriterFormatter<'_, '_> {}" "$out/json/src/value/mod.rs"
sed '/^impl<.a, W: ProbeOutput/,$d' research/work-items/RE-005-compact-operation-50c5a90/vec.rs >>"$j"
python3 "$p/specialize.py" "$out"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=4
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin yy -- -Ccodegen-units=8
deps="$out/x86_64-unknown-linux-gnu/release/deps"
mkdir "$out/objects"
cp "$deps"/yy-*.rcgu.o "$out/objects/"
# Control changes only ownership of the state at the last call.
sed -i 's/Ok(r.close())/r.end()/' "$out/harness/src/bin/yy.rs"
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin yy -- -Ccodegen-units=8
