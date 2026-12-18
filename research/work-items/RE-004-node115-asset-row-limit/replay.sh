#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
model=research/work-items/RE-005-node115-error-drop-glue/candidate
mkdir -p work
out=$(mktemp -d work/row-limit.XXXXXXXX)
rustc +1.95.0 -Vv
sha256sum "$model"/{Cargo.toml,Cargo.lock,src/tags.rs} "$p/rows.rs"
sed 's/E0(\[u64; 11\])/E0([u128; 6])/' "$model/src/tags.rs" >"$out/tags.rs"
cp "$p/rows.rs" "$out/main.rs"
unset RUSTFLAGS
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
flags=(--target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Cembed-bitcode=yes
       -Coverflow-checks=on -Ldependency="$d" -Ldependency="$out/target/release/deps")
for lib in anyhow bytes rmp_serde serde serde_json tikv_jemallocator; do
    files=("$d/lib$lib"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$lib=${files[0]}")
done
for pass in a b boundary; do
    if [[ $pass == boundary ]]; then
        sed 's/value > 10_000/value >= 10_000/' "$p/rows.rs" >"$out/main.rs"
    fi
    dst="$out/$pass"
    mkdir "$dst"
    rustc +1.95.0 "${flags[@]}" -Ccodegen-units=4 -Clto=thin -Csave-temps -Cllvm-args=-threads=3 \
        --out-dir "$dst" --crate-name node115_error_drop "$out/main.rs"
done
cp "$p/rows.rs" "$out/main.rs"
python3 "$p/census.py" "$out" "$@"
rustc +1.95.0 "${flags[@]}" --test -Ccodegen-units=4 "$out/main.rs" -o "$out/test"
"$out/test" --test-threads=1
echo 'Row limit checks passed'
