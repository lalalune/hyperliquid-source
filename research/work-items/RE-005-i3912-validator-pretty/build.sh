#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$1
[[ $out =~ ^work/[a-zA-Z0-9_-]+$ && ! -e $out ]]
mkdir "$out"
cp -R research/work-items/RE-010-i3912-action-serializers-rmp0814/harness "$out/"
cp -R src/node-runtime/vendor/serde_json-1.0.154 "$out/json"
sed -i -e 's|../../../../src/|../../../src/|g' -e 's|../../RE-012-|../../../research/work-items/RE-012-|' \
    -e 's|../../../src/node-runtime/vendor/serde_json-1.0.154|../json|' "$out/harness/Cargo.toml"
cp "$p/cv.rs" "$out/harness/src/bin/"
export CARGO_TARGET_DIR="$PWD/$out" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=4
j="$out/json/src/ser.rs"
sed -i -e '65,1490s/W: io::Write/W: ProbeOutput/' -e '2179,2200s/W: io::Write/W: ProbeOutput/' \
    -e '191s/format_escaped_str(\&mut self.writer, /self.writer.emit_string(/' -e '189s/inline/inline(always)/' "$j"
sed -i "226i\        impl crate::ser::ProbeOutput for \&mut WriterFormatter<'_, '_> {}" "$out/json/src/value/mod.rs"
sed -i -e "141b yes" -e "213b yes" -e "224b yes" -e "490b yes" -e "514b yes" -e "537b yes" -e "545b yes" -e "619b yes" -e "645b yes" -e "1654b yes" -e b -e :yes -e "s/inline/inline(always)/" "$j"
# Compact string escaping is common to both JSON formatters.
sed '/^impl<.a, W: ProbeOutput/,$d' research/work-items/RE-005-compact-operation-50c5a90/vec.rs >>"$j"

python3 - "$j" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
header = '    #[inline]\n    fn serialize_newtype_variant<T>'
i = s.index('        tri!(self', s.index(header))
j = s.index('        tri!(self.serialize_str(variant));', i)
opening = s[i:j]
# Preserve diagnostic line numbers in the borrowed source.
s = s[:i] + '        tri!(self.start_variant());' + '\n'*opening.count('\n') + s[j:]
s = s.replace(header, header.replace('inline', 'inline(always)'), 1)
s += """
impl<W: ProbeOutput, F: Formatter> Serializer<W,F> {
    #[inline]
    fn start_variant(&mut self) -> Result<()> {
""" + opening + """        Ok(())
    }
}
"""
p.write_text(s)
PY
sed -i '619s/inline(always)/inline(never)/' "$j"
cp -R src/node-runtime/vendor/serde_core-1.0.229 "$out/core"
sed -i 's|../../../src/node-runtime/vendor/serde_core-1.0.229|../core|' "$out/harness/Cargo.toml"
sed -i '/^pub trait SerializeStructVariant {/a\    /// Borrowed close for the Vec probe.\n    fn close(\&mut self) -> Self::Ok { unreachable!() }' "$out/core/src/ser/mod.rs"
python3 - "$j" <<'PYCODE'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
i = s.index('    #[inline]\n    fn end(self)', s.index("impl<'a, W, F> ser::SerializeStructVariant"))
j = s.index('\n}', i)
end = s[i:j].replace('fn end(self) -> Result<()> {', 'fn close(&mut self) {')
end = end.replace('inline]', 'inline(never)]').replace('match state {', 'let ser = &mut **ser;\n                match state {')
end = end.replace('tri!(', '').replace('.map_err(Error::io))', '.unwrap()').replace('.map_err(Error::io)', '.unwrap()')
p.write_text(s[:j] + '\n' + end + s[j:])
PYCODE
compile() {
    cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu \
        --manifest-path "$out/harness/Cargo.toml" --bin cv -- -Ccodegen-units=8
}
compile
deps="$out/x86_64-unknown-linux-gnu/release/deps"
mkdir "$out/objects"
cp "$deps"/cv-*.rcgu.o "$out/objects/"
sed -i 's/Ok(r.close())/r.end()/g' "$out/harness/src/bin/cv.rs"
compile
