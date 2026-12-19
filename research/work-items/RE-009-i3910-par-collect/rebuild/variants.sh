#!/bin/sh
# Negative-control sweep (RE-009 #3910): rewrite rayon 1.10.0's Vec::par_extend append loop in a
# scratch copy under work/ and rebuild the probe for each loop shape and codegen-unit count.
# Usage (repository root): sh research/work-items/RE-009-i3910-par-collect/rebuild/variants.sh
set -eu
R=$PWD/research/work-items/RE-009-i3910-par-collect/rebuild
W=$PWD/work/i3910-par-collect-variants
V=$PWD/src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0
rm -rf "$W"; mkdir -p "$W"; cp -r "$V" "$W/rayon"; cp "$R/Cargo.lock" "$R/main.rs" "$W/"
sed -e "s#\.\./\.\./\.\./\.\./#$PWD/#g" -e "s#^rayon = { path = .*#rayon = { path = \"$W/rayon\" }#" \
    "$R/Cargo.toml" > "$W/Cargo.toml"
for v in base foreach pop fn; do
  for c in 6 7 8 10 16; do
    cp "$V/src/iter/extend.rs" "$W/rayon/src/iter/extend.rs"
    python3 -B - "$v" "$W/rayon/src/iter/extend.rs" <<'PY'
import sys
v, p = sys.argv[1:]
s = open(p).read()
old = """                self.reserve(list.iter().map(Vec::len).sum());
                for mut other in list {
                    self.append(&mut other);
                }"""
assert old in s
new = {
    "base": old,
    "foreach": """                self.reserve(list.iter().map(Vec::len).sum());
                list.into_iter().for_each(|mut other| self.append(&mut other));""",
    "pop": """                self.reserve(list.iter().map(Vec::len).sum());
                let mut list = list;
                while let Some(mut other) = list.pop_front() {
                    self.append(&mut other);
                }""",
    "fn": "                vec_append(self, list);",
}[v]
s = s.replace(old, new)
if v == "fn":
    s += """
fn vec_append<T>(vec: &mut Vec<T>, list: LinkedList<Vec<T>>) {
    let len = list.iter().map(Vec::len).sum();
    vec.reserve(len);
    for mut other in list {
        vec.append(&mut other);
    }
}
"""
open(p, "w").write(s)
PY
    sed -i "s/^codegen-units = .*/codegen-units = $c/" "$W/Cargo.toml"
    CARGO_TARGET_DIR=$W/target cargo +1.95.0 build -q --release --offline --locked --manifest-path "$W/Cargo.toml"
    echo "== loop $v, codegen-units $c"
    python3 -B "$R/compare.py" "$W/target/release/par-collect" | grep '^0x231e880' || echo "no outlined collect_extended"
  done
done
rm -rf "$W"
