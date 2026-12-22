#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-001-node115-i3906-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
w=$(mktemp -d work/i3906-a.XXXXXX)
b=work/i3906-a-build
cargo +1.95.0 build --locked --offline -j2 --target-dir "$b" --manifest-path src/node115-base/Cargo.toml
cp "$p/cases.rs" "$w/"
run_case() {
    rustc +1.95.0 --edition=2024 -C panic=unwind -L dependency="$b/debug/deps" \
        --extern node115_base="$b/debug/libnode115_base.rlib" "$w/cases.rs" -o "$w/run"
    "$w/run" >"$w/$1" 2>"$w/$1.stderr"
}
cp "$p/batch.rs" "$w/"
run_case actual
sed 's/!= 0x1a2/!= 0x1a3/' "$p/batch.rs" >"$w/batch.rs"
run_case wrong_tag
# Move policy into the operation. Batch destruction now precedes guard pop.
sed 's/move || apply(batch), false, worker/move || {worker(); apply(batch)}, true, || false/' \
    "$p/batch.rs" >"$w/batch.rs"
run_case late_policy
python3 -B "$p/check.py" "$w/actual" "$w/wrong_tag" "$w/late_policy" | tee "$w/offline.log"
cmp "$p/offline.log" "$w/offline.log"
