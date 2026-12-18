#!/usr/bin/env bash
set -eu
# Run from the repository root. Reuse the exact Date/Wei probe and lock.
base=research/work-items/RE-001-node115-foundation-json-date-wei
(cd "$base" && sha256sum --quiet -c MANIFEST.sha256)
[[ "$1" =~ ^[A-Za-z0-9_-]+$ ]]
out="work/$1"
mkdir "$out" "$out/src"
cp "$base"/{Cargo.lock,build.sh} "$out/"
sed -e 's|\.\./\.\./\.\./src|../../src|g' \
    -e 's|\.\./RE-|../../research/work-items/RE-|g' "$base/Cargo.toml" > "$out/Cargo.toml"
cp "$base/src/lib.rs" "$out/src/"
sed '/fn main() {/a\    black_box(read::<chrono::NaiveDateTime, Wei> as *const ());' \
    "$base/src/main.rs" > "$out/src/main.rs"
if [[ "${2:-}" == older ]]; then
    sed -i -e 's/version = "1.0.154"/version = "=1.0.140"/' \
        -e '/^serde_json = { path/d' -e '/^zmij = { path/d' "$out/Cargo.toml"
    cp "$(dirname "$0")/older.lock" "$out/Cargo.lock"
fi
bash "$out/build.sh" "$out/target"
