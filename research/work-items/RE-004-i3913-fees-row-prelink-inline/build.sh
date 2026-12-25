#!/bin/bash
# Two independent dependency trees, then one row build per map-iterator form.
set -euo pipefail
p=$(realpath "$(dirname "$0")")
cd "$p/../../.."
d=work/fees-row-prelink
mkdir -p "$d"
rustc +1.95.0 -Vv
python3 - "$d" <<'PY'
from pathlib import Path
import re
import sys
d = Path(sys.argv[1])
base = Path('research/work-items/RE-004-fees-user-row/user.rs').read_text()
base = base.replace('path = "../RE-', 'path = "../../research/work-items/RE-')
base = base.replace('    #[derive(Serialize)]\n    pub struct Address', '    pub struct Address')
base = base.replace("b'r' => pos += 23,", """b'r' => {
                            assert_eq!(&named[pos..pos+4], b"\\xd9\\x2a0x");
                            assert_eq!(named[pos+4..pos+44], b"07".repeat(20));
                            pos += 44
                        },""")
base += """
impl Serialize for record::Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut text = [0u8; 42];
        s.serialize_str(hex_text::to_hex_raw(&mut text, &self.0, false))
    }
}
"""
maps = 'research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs'
hinted, n = re.subn(r'(\n\s*)(pub fn iter\()', r'\1#[inline]\1\2', Path(maps).read_text())
assert n == 1 and base.count('"../../' + maps + '"') == 1 and base.count('rename = "F"') == 1
(d/'maps_inline.rs').write_text(hinted)
(d/'plain.rs').write_text(base)
(d/'iter.rs').write_text(base.replace('"../../' + maps + '"', '"maps_inline.rs"'))
(d/'wrong.rs').write_text(base.replace('rename = "F"', 'rename = "f"'))
PY
# a and b share one source tree, since its path enters the crate hash.
for run in a b none; do
    r=$d/$run
    s=$d/src
    [ "$run" = none ] && s=$d/src-none
    rm -rf "$r" "$s"
    mkdir -p "$r" "$s/harness" "$s/rmp-serde"
    cp -r research/work-items/RE-004-node115-token-info-writers/harness/. "$s/harness/"
    cp -r src/node-runtime/vendor/rmp-serde-1.3.0/. "$s/rmp-serde/"
    sed -i "s@../../../../src/node-runtime/vendor/rmp-serde-1.3.0@../rmp-serde@
        s@../../RE-001-node115-alt-indexmap@../../../../research/work-items/RE-001-node115-alt-indexmap@" "$s/harness/Cargo.toml"
    if [ "$run" != none ]; then
        python3 - "$s/rmp-serde/src/encode.rs" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
for sig in ('    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {\n        encode::write_str',
            '    fn serialize_some<T: ?Sized + serde::Serialize>(self, v: &T)'):
    assert text.count(sig) == 1
    text = text.replace(sig, '    #[inline]\n' + sig)
path.write_text(text)
PY
    fi
    cargo +1.95.0 build --offline --locked -j3 --release -p token_info_bin \
        --manifest-path "$s/harness/Cargo.toml" --target-dir "$r/libs" >"$d/$run.log" 2>&1
    libs=$r/libs/release/deps
    args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs")
    for dep in serde serde_json tikv_jemallocator chrono rmp_serde hex_text; do
        files=("$libs/lib$dep-"*.rlib)
        test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
        args+=(--extern "$dep=${files[0]}")
    done
    forms="plain iter"
    [ "$run" = b ] && forms="plain iter wrong"
    for form in $forms; do
        mkdir -p "$r/$form"
        rustc +1.95.0 "${args[@]}" --crate-name user -Ccodegen-units=16 -Clto=thin \
            -Cllvm-args=-inline-threshold=200 -Csymbol-mangling-version=v0 -Cllvm-args=-inlinecold-threshold=120 \
            -Cllvm-args=-unswitch-threshold=150 -Csave-temps --out-dir "$r/$form" "$d/$form.rs"
        echo "$run $form"
        nm -SC "$r/$form"/user.user.*.o | grep ' T .*FeeRow as serde_core.*Serializer<.*Vec<u8>>>$'
    done
    [ "$run" = none ] && continue
    rustc +1.95.0 "${args[@]}" --test "$d/iter.rs" -o "$r/tests"
    "$r/tests" --test-threads=1 tests:: | sed -e 's/; finished in .*//' -e '/^$/d'
done
