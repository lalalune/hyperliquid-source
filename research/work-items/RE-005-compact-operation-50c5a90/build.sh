#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work folder}
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
here=$(dirname "$0")
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
cp -R src/node115-alt-trading-action-serialize "$out/action"
sed -i 's|path = "../|path = "../../../src/|g' "$out/action/Cargo.toml"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node115-alt-trading-action-serialize|../action|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' \
    -e 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' "$out/harness/Cargo.toml"
a="$out/action/src/outcome.rs"
sed -i 's/, Index,/,/;s/quote_token: Index/quote_token: u64/;s/pub outcome: Index/pub outcome: u64/;s/question: Index/question: Question/;s/outcome: Index/outcome: Outcome/' "$a"
cat "$here/ids.rs" >>"$a"
sed -i '1855i\    #[inline(always)]' "$out/core/src/ser/mod.rs"
sed -i '10s/inline/inline(always)/;53s/inline/inline(always)/' "$out/core/src/ser/impls.rs"
j="$out/json/src/ser.rs"
sed -i -e '65,1490s/W: io::Write/W: ProbeOutput/' -e '2179,2200s/W: io::Write/W: ProbeOutput/' \
    -e '191s/format_escaped_str(\&mut self.writer, /self.writer.emit_string(/' \
    -e '141b inline' -e '189b inline' -e '213b inline' -e '224b inline' \
    -e '490b inline' -e '514b inline' -e '537b inline' -e '545b inline' \
    -e '619b inline' -e '645b inline' -e '1654b inline' \
    -e '2069i\#[inline(always)]' -e 'b' -e ':inline' -e 's/inline/inline(always)/' "$j"
python3 - "$j" "$here" <<'PY'
from pathlib import Path
import sys
path, folder = map(Path, sys.argv[1:])
s = path.read_text()
i = s.index("impl<'a, W, F> ser::SerializeStruct for")
j = s.index("struct MapKeySerializer", i)
path.write_text(s[:i] + (folder/'fields.rs').read_text() + s[j:] + (folder/'vec.rs').read_text())
PY
sed -i "226i\\        impl crate::ser::ProbeOutput for \\&mut WriterFormatter<'_, '_> {}" "$out/json/src/value/mod.rs"
cp "$here/probe.rs" "$out/harness/src/bin/indented.rs"
if [[ ${2:-} == control ]]; then
    sed -i '/::root::<Bare>/d' "$out/harness/src/bin/indented.rs"
fi
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$out/harness/Cargo.toml" --bin indented -- -Ccodegen-units=7
