#!/usr/bin/env bash
set -euo pipefail
out=$1
[[ $out =~ ^work/[A-Za-z0-9_-]+$ && ! -e $out ]]
case "$2" in
    compact|wide) key=always ;;
    pretty) key=never ;;
    *) exit 2 ;;
esac
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
t="$out/harness"
sed -i -e 's|../../../../src|../../../src|g' -e 's|../../RE-012|../../../research/work-items/RE-012|g' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' "$t/Cargo.toml"
j=$out/json/src/ser.rs
sed -i -e '65,1490s/W: io::Write/W: ProbeOutput/' -e '2179,2200s/W: io::Write/W: ProbeOutput/' \
    -e '191s/format_escaped_str(\&mut self.writer, /self.writer.emit_string(/' \
    -e "619s/inline/inline($key)/" -e '645s/inline/inline(always)/' -e '189s/inline/inline(always)/' "$j"
cat research/work-items/RE-005-compact-operation-50c5a90/vec.rs >>"$j"
sed -i "226i\\        impl crate::ser::ProbeOutput for \\&mut WriterFormatter<'_, '_> {}" "$out/json/src/value/mod.rs"
cp "$(dirname "$0")/probe.rs" "$t/src/main.rs"
if [[ $2 == wide ]]; then
    sed -i -E 's/u8; *16/u8; 20/g;s/0; *34/0; 42/g' "$t/src/main.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps --cap-lints=allow' CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$t/Cargo.toml" --bin alt-action-harness --features inline-maps -- -Ccodegen-units=4
