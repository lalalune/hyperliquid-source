#!/usr/bin/env bash
# RE-005 #3912. Reuse the tested Price probe from the frame comparison.
set -euo pipefail
libs=${1:?work/aw.* dependency directory from RE-005-node115-m-action-wire-a/replay.sh}
profile=${2:?output directory from RE-005-node115-trailing-stop-frames/link.sh}
dest=${3:?new work/ directory}
here=$(dirname "$0")
target=x86_64-unknown-linux-gnu
dep=$libs/deps/$target/release/deps
host=$libs/deps/release/deps
jem=("$dep"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
mkdir "$dest"
export LIBLLVM="$(rustc +1.95.0 --print sysroot)/lib/libLLVM.so.22.1-rust-1.95.0-stable"
printf '#!/usr/bin/env bash\nexec python3 -B %q "$@"\n' "$here/forward.py" > "$dest/probe-cc"
chmod +x "$dest/probe-cc"
rustc +1.95.0 --version --verbose
sha256sum "$profile/price.rs" "$LIBLLVM"
for n in 1 2; do
    dir=$dest/$n
    mkdir "$dir"
    cp "$profile/price.rs" "$dir/driver.rs"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target" \
        -L "dependency=$dep" -L "dependency=$host" --extern "tikv_jemallocator=$jem" \
        --extern "serde_json=$libs/json/libserde_json.rlib" --extern "serde=$libs/serde/libserde.rlib" \
        -Clto=thin -Csave-temps --crate-name tagged_arm_rmp --out-dir "$dir" "$dir/driver.rs" \
        -Ccodegen-units=2 -Cllvm-args=-inlinehint-threshold=225 -Clinker-flavor=gcc -Clinker="$dest/probe-cc"
done
