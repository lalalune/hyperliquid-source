#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
out=${1:?fresh path under work}
harness=research/work-items/RE-004-i3908-p02g-order-core-pretty/harness
mkdir "$out"
cp -r "$harness/l/src" "$out/src"
cp "$here/state.rs" "$out/src/test.rs"
export CARGO_TARGET_DIR="$PWD/$out/target"
RUSTFLAGS="-Csave-temps" cargo +1.95.0 build --jobs 4 --release \
    --target x86_64-unknown-linux-gnu --locked --offline --manifest-path "$harness/Cargo.toml" \
    -p trading_state_encoders --lib >"$out/deps.log" 2>&1 || { tail -14 "$out/deps.log"; exit 1; }
cd "$out"
python3 - <<'PY'
from pathlib import Path
p = Path("src/body.rs")
s = p.read_text()
start = s.index("#[derive(Ser, PartialEq)] pub struct CStaking {")
end = s.index("\n}", start)
body = s[start:end]
assert body.count('#[serde(skip_serializing_if = "is_default")] ') == 5
body = body.replace('#[serde(skip_serializing_if = "is_default")] ', '')
p.write_text(s[:start] + body.replace("derive(Ser, PartialEq)", "derive(PartialEq)") + s[end:])
PY
deps=target/x86_64-unknown-linux-gnu/release/deps
args=()
for lib in serde serde_json rmp_serde indexmap rustc_hash chrono const_hex tikv_jemallocator; do
    file=("$deps"/lib"$lib"-*.rlib)
    test "${#file[@]}" = 1
    args+=(--extern "$lib=${file[0]}")
done
for mode in shared local; do
    if [[ $mode == local ]]; then
        sed -i '/^type Compound/,$d' src/test.rs
    fi
    mkdir "$mode"
    rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 \
        -Coverflow-checks=yes -L dependency="$deps" -L dependency=target/release/deps \
        -Ccodegen-units=16 -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-threads=3 \
        --crate-name=p --crate-type=cdylib "${args[@]}" --out-dir "$mode" src/test.rs
done
