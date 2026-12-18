#!/usr/bin/env bash
set -eu
lib=$1
out=$2
deps=$lib/x86_64-unknown-linux-gnu/release/deps
mkdir "$out"
cp -r src/node-runtime/vendor/serde_json-1.0.154/src "$out"/
cp src/node-runtime/vendor/serde_json-1.0.154/{README.md,Cargo.toml} "$out"/
sed -i '/^fn format_escaped_str_contents</i#[inline(never)]' "$out/src/ser.rs"
sed -i "1654s/inline/inline(always)/;141s/inline/inline(always)/" "$out/src/ser.rs"
python3 - "$out/src/ser.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
i=s.index('    fn serialize_newtype_variant<T>(')
b=s.index('        tri!',i)
e=s.index('\n    }',b)
s=s[:b]+'''        self.write_variant(variant, value)'''+'\n'*s[b:e].count('\n')+s[e:]+'''
impl<W: io::Write, F: Formatter> Serializer<W, F> {
    #[inline(never)]
    /// Write a named newtype variant in pretty or compact JSON.
    pub fn write_variant<T: ?Sized + Serialize>(&mut self, variant: &'static str, value: &T) -> Result<()> {
        use serde::Serializer as _;
'''+s[b:e]+'''
    }
}
'''
p.write_text(s)
PY
e=()
for name in itoa memchr serde_core zmij;do
  rlib=("$deps/lib$name"-*.rlib)
  test "${#rlib[@]}" = 1
  e+=(--extern "$name=${rlib[0]}")
done
rustc +1.95.0 --crate-name serde_json --cfg 'fast_arithmetic="64"' --edition=2021 --crate-type rlib -O --target x86_64-unknown-linux-gnu -Ccodegen-units=4 -Cembed-bitcode=yes -Coverflow-checks=yes -L dependency="$deps" "${e[@]}" --cfg 'feature="std"' --cfg 'feature="default"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' --out-dir "$out" "$out/src/lib.rs"
p=research/work-items/RE-005-i3912-vote-pretty
h=research/work-items/RE-002-i3929-p12-vote-action-pretty-json/harness/src
base=$out
for units in 4 8; do
    out=$base/$units
mkdir "$out"
patch -s -o "$out/vote_action.rs" "$h/vote_action.rs" <"$p/vote_action.patch"
patch -s -o "$out/test.rs" "$h/main.rs" <"$p/main.patch"
sed -n '/^pub enum Mode {/,/^}/p' src/node115-alt-trading-action-serialize/src/vote_global.rs | sed '1i#[derive(Serialize)]' | sed "s/M(u64)/M(Value)/" >>"$out/vote_action.rs"
sed -i '/vote_action::retain/a\    black_box(vote_action::Mode::serialize::<Sink> as *const ());' "$out/test.rs"
sed -i "/impl Serialize for Value {/{n;d;}" "$out/vote_action.rs"
sed -i "/vote_action::retain/a\    black_box(serde_json::Serializer::<&mut Vec<u8>,serde_json::ser::PrettyFormatter>::write_variant::<vote_action::Value> as *const ());" "$out/test.rs"
deps=$lib/x86_64-unknown-linux-gnu/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$lib/release/deps" --target x86_64-unknown-linux-gnu)
for name in serde tikv_jemallocator node115_alt_trading_action_serialize; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
args+=(--extern "serde_json=$base/libserde_json.rlib")
(cd "$out"
"${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Clinker=true -Csave-temps -Cllvm-args=-threads=2 -Ccodegen-units=$units \
    -Cllvm-args=-inline-threshold=250 -Cllvm-args=-inlinehint-threshold=250 test.rs)
done
