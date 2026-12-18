#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
items=research/work-items
tuple=$items/RE-012-node115-tuple-line-writers/probe
tmp=$(mktemp -d "$PWD/work/variant-fields.XXXXXXXX")
cp -r "$items/RE-012-node115-json-line-writer/probe" "$tmp/probe"
cp -r src/node115-base/vendor/chrono-0.4.38 "$tmp/probe/chrono"
cp -r src/node-runtime/vendor "$tmp/probe/vendor"
cp -r "$tuple/itoa-1.0.11" "$tuple/Cargo.lock" "$tuple/Cargo.toml" "$tmp/probe/"
for krate in node base; do
    cp "$tuple/$krate/Cargo.toml" "$tmp/probe/$krate/"
done
cat "$items/RE-001-node115-clocked-writers/hex.rs" >>"$tmp/probe/base/src/records.rs"
file="$tmp/probe/vendor/serde_core-1.0.229/src/ser/mod.rs"
test "$(grep -c 'fn serialize_entry<K, V>' "$file")" = 1
sed -i '/fn serialize_entry<K, V>/i\    #[inline(always)]' "$file"
rustc +1.95.0 -Vv
(cd "$tmp/probe" && cargo +1.95.0 build -j4 --release --offline --locked -p base --target-dir "$tmp/target")
deps=$tmp/target/release/deps
args=()
for name in base chrono serde serde_json; do
    files=("$deps"/lib$name-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern="$name=$files")
done
model=$items/RE-001-node115-consensus-error-fields/diag.rs
echo "c3590aa0e3607a0300f4bfc5393220b0067fa341891b10f424d2e5e5f2846c44  $model" | sha256sum --check --quiet
for mode in first second key length; do
    mkdir "$tmp/$mode"
    sed 's/node_ip: Ipv4Addr/node_ip: NodeIp/' "$model" >"$tmp/$mode/fields.rs"
    cat "$here/fields.rs" >>"$tmp/$mode/fields.rs"
    if [[ $mode == key ]]; then
        sed -i 's/node_ip: NodeIp/node_ix: NodeIp/' "$tmp/$mode/fields.rs"
    elif [[ $mode == length ]]; then
        sed -i 's/expected: Hardfork/expected_version: Hardfork/' "$tmp/$mode/fields.rs"
    fi
    (cd "$tmp/$mode" && rustc +1.95.0 -Copt-level=3 -Ccodegen-units=16 -Cllvm-args=-threads=2 \
        -Clto=thin --crate-name=errors --edition=2021 --crate-type=bin -Crelocation-model=pie \
        -Coverflow-checks=yes --emit=obj -Ldependency="$deps" "${args[@]}" fields.rs)
done
python3 -B "$here/census.py" "$tmp" "$@"
