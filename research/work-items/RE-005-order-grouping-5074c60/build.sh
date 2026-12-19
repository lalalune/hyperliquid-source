#!/usr/bin/env bash
set -euo pipefail
out=$1
[[ $out =~ ^work/[A-Za-z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-alt-action-serializers/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
t="$out/harness"
sed -i -e 's|../../../../src|../../../src|g' -e 's|../../RE-012|../../../research/work-items/RE-012|g' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' "$t/Cargo.toml"
j=$out/json/src/ser.rs
sed -i -e '65,1490s/W: io::Write/W: ProbeOutput/' -e '2179,2200s/W: io::Write/W: ProbeOutput/' \
    -e '191s/format_escaped_str(\&mut self.writer, /self.writer.emit_string(/' \
    -e "619s/inline/inline(always)/" -e '645s/inline/inline(always)/' -e '134s/inline/inline(always)/;1643s/inline/inline(always)/' \
    -e '213s/inline/inline(always)/;224s/inline/inline(always)/;232s/inline/inline(always)/;189s/inline/inline(always)/' "$j"
# Follow the JSON formatter for both delimiters. The control uses the
# vector extension directly for both writes.
vec=research/work-items/RE-005-compact-operation-50c5a90/vec.rs
if [[ ${2:-} == control ]]; then
    sed 's/append_byte(w, b.*);/w.extend_from_slice(b"\\x22");/' "$vec" >>"$j"
else
    sed -e 's/fn emit_string<F: Formatter>(\&mut self, _: \&mut F/fn emit_string<F: Formatter>(\&mut self, formatter: \&mut F/' \
        -e '0,/append_byte(w, b.*);/s//formatter.begin_string(w)?;/' \
        -e 's/append_byte(w, b.*);/formatter.end_string(w)?;/' "$vec" >>"$j"
fi
cat "$(dirname "$0")/field.rs" >>"$j"
sed -i "226i\\        impl crate::ser::ProbeOutput for \\&mut WriterFormatter<'_, '_> {}" "$out/json/src/value/mod.rs"
cp "$(dirname "$0")/probe.rs" "$t/src/main.rs"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps --cap-lints=allow' CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$t/Cargo.toml" --bin alt-action-harness --features inline-maps -- -Ccodegen-units=4
