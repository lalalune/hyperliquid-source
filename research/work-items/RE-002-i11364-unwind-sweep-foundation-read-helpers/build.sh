#!/usr/bin/env bash
# RE-001 #3906, RE-002 #11364. Offline compilation only. No probe or node execution.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
p=research/work-items
packet=$p/RE-002-i11364-unwind-sweep-foundation-read-helpers
b=$p/RE-001-node115-foundation
command=$p/RE-012-node115-startup-output-1536720
mkdir -p work
root=$(mktemp -d "$PWD/work/read-helpers.XXXXXXXX")
echo "$root"
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
flags=(--offline --locked -j4 --release)
cargo +1.95.0 rustc "${flags[@]}" --manifest-path "$p/RE-009-node115-file-utils/Cargo.toml" \
    -p app --target-dir "$root/find" -- -Csave-temps -Clinker=true
for package in "$b-remove-dir-if-dir" "$p/RE-009-node115-restore-directory-copy"; do
    cargo +1.95.0 build "${flags[@]}" --lib --manifest-path "$package/Cargo.toml" --target-dir "$root/deps"
done
d=$root/deps/release/deps
mkdir "$root/age"
rustc +1.95.0 --crate-name faprobe --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
    -Crelocation-model=pie -Ccodegen-units=1 -Clto=thin -Csave-temps -Clinker=true \
    --out-dir "$root/age" -L "dependency=$d" --extern "anyhow=$(echo "$d"/libanyhow-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$b-file-age/main.rs"

# Read the same command result with the original and the three-unit root.
bash "$command/build.sh" "$root/deps" "$root/command-probe" selected
sed -e "s|^src=.*|src=$command|" -e 's/codegen-units=16/codegen-units=3/' \
    "$command/build.sh" >"$root/three.sh"
bash "$root/three.sh" "$root/deps" "$root/cmd3" selected

# Keep the original two-unit output control. For the joint builds share
# Prepared<Temp>, wait and read. Move just the single-attempt wrapper.
sed -e "s|^packet=.*|packet=$b-curl-output|" -e 's/-Csave-temps/-Csave-temps -Clinker=true/' \
    "$b-curl-output/build.sh" >"$root/solo.sh"
bash "$root/solo.sh" "$root/output" "$d"
src=$root/combined
mkdir "$src"
cp "$b-curl-wait/"{bound,backend,driver}.rs "$src/"
tail -n+14 "$b-curl-output/bound.rs" >>"$src/bound.rs"
tail -n+3 "$b-curl-output/backend.rs" >>"$src/backend.rs"
sed -i '/^fn main() {/a\    black_box(backend::output as *const ());' "$src/driver.rs"
sed -e 's|^packet=.*|packet=$(dirname "$0")/combined|' \
    -e "s|\${packet%-\*}/base.rs|$b-curl/base.rs|" \
    -e 's/codegen-units=2/codegen-units=4/' -e 's/-Csave-temps/-Csave-temps -Clinker=true/' \
    "$b-curl-output/build.sh" >"$root/four.sh"
cp "$src/backend.rs" "$root/pair.rs"
once=$b-curl-output-once/harness/backend/src/lib.rs
tail -n+4 "$once" >>"$src/backend.rs"
sed -i '/black_box(backend::output as/a\    black_box(backend::output_once as *const ());' "$src/driver.rs"
bash "$root/four.sh" "$root/triple4" "$d"
cp "$root/pair.rs" "$src/backend.rs"
sed -i 's/backend::output_once as/output_once as/' "$src/driver.rs"
tail -n+4 "$once" | sed 's/prepared: Prepared<Temp>/prepared: node115_base::curl::Prepared<Temp>/' >>"$src/driver.rs"
bash "$root/four.sh" "$root/all" "$d"
python3 -B "$packet/replay.py" --objects "$root" "$@"
