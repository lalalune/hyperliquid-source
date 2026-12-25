#!/usr/bin/env bash
# Run from the repository root. Everything written goes into a fresh directory in work/.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
sha256sum --check "$here/inputs.sha256"
mkdir -p work
tmp=$(mktemp -d "${TMPROOT:-$PWD/work}/dispatch-3926.XXXXXXXX")
echo "scratch: $tmp" >&2
items=research/work-items
tuple=$items/RE-012-node115-tuple-line-writers/probe
cp -r "$items/RE-012-node115-json-line-writer/probe" "$tmp/probe"
cp -r src/node115-base/vendor/chrono-0.4.38 "$tmp/probe/chrono"
cp -r src/node-runtime/vendor "$tmp/probe/vendor"
cp -r "$tuple/itoa-1.0.11" "$tuple/Cargo.lock" "$tuple/Cargo.toml" "$tmp/probe/"
for krate in node base; do
    cp "$tuple/$krate/Cargo.toml" "$tmp/probe/$krate/"
done
cat "$items/RE-001-node115-clocked-writers/hex.rs" >>"$tmp/probe/base/src/records.rs"
python3 - "$tmp/probe/base/src/records.rs" <<'PY'
import sys,pathlib
p=pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace('pub fn write<T: Serialize>', '#[inline(always)]\n    pub fn write<T: Serialize>'))
PY
rustc +1.95.0 -Vv
file="$tmp/probe/vendor/serde_json-1.0.154/src/ser.rs"
python3 - "$file" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); t=p.read_text()
for method in ['serialize_u64','write_u64']:
 assert '#[inline]\n    fn '+method in t
 t=t.replace('#[inline]\n    fn '+method,'#[inline(always)]\n    fn '+method,1)
p.write_text(t)
PY
sed 's/node_ip: Ipv4Addr/node_ip: NodeIp/' "$items/RE-001-node115-consensus-error-fields/diag.rs" >"$tmp/current.rs"
cat "$items/RE-008-node115-error-ip/roots.rs" "$here/retained.rs" >>"$tmp/current.rs"
build() {
    (cd "$tmp/probe" && cargo +1.95.0 build --jobs 1 --target x86_64-unknown-linux-gnu \
        --release --offline --locked -p base --target-dir "$tmp/target")
    deps="$tmp/target/x86_64-unknown-linux-gnu/release/deps"
    args=()
    for name in base chrono serde serde_json itoa; do
        files=("$deps"/lib"$name"-*.rlib)
        test "${#files[@]}" = 1
        args+=(--extern="$name=${files[0]}")
    done
    for out in "$@"; do
        mkdir "$tmp/$out"
        cp "$tmp/current.rs" "$tmp/$out/fields.rs"
        (cd "$tmp/$out" && rustc +1.95.0 --target x86_64-unknown-linux-gnu \
            -Copt-level=3 -Ccodegen-units=8 -Clto=thin --crate-name=errors --edition=2021 \
            --crate-type=bin -Crelocation-model=pie -Coverflow-checks=yes --emit=obj \
            -Ldependency="$deps" -Ldependency="$tmp/target/release/deps" "${args[@]}" fields.rs)
    done
}
build first second
python3 - "$tmp/probe/vendor/serde_core-1.0.229/src/ser/mod.rs" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); t=p.read_text()
assert t.count('    fn serialize_entry<K, V>')==1
p.write_text(t.replace('    fn serialize_entry<K, V>','    #[inline(always)]\n    fn serialize_entry<K, V>'))
PY
build inline1 inline2
python3 -B "$here/check.py" "$tmp"
