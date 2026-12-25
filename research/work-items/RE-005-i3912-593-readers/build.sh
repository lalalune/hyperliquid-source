#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=research/work-items
user=$root/RE-008-i3928-exchange-user-known-115/harness
err=$root/RE-012-info-error-cleanup-115
tags=$root/RE-005-node115-error-drop-glue/candidate/src/tags.rs
out=${1:?fresh directory under work/}
mkdir "$out"
out=$(realpath "$out")
mkdir "$out"/{src,positive,rotated}
cp "$user"/src/{ex,types}.rs "$p"/{probe,shares,tests}.rs "$out/src"
# Same error layout as the registered 0x5951270 destructor in RE-009-abci-check-drop.
grep -Fq 'E0([u64; 11])' "$tags"
sed -e '1i#[repr(align(16))]' -e 's/E0(\[u64; 11\])/E0([u64; 13])/' "$tags" >"$out/src/model.rs"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RUSTFLAGS="-Cllvm-args=-threads=1"
rustc +1.95.0 -vV
cargo +1.95.0 -V
sha256sum "$user"/Cargo.lock "$err"/Cargo.lock "$tags"
(cd "$out/src" && sha256sum *.rs)
function dependencies() {
    local dir=$1 name=$2
    shift 2
    cargo +1.95.0 build --manifest-path "$dir/Cargo.toml" --locked --offline --release \
        --target-dir "$out/$name" "$@" >"$out/$name.log" 2>&1 || { tail -20 "$out/$name.log"; return 1; }
}
dependencies "$user" user -p primitive-types -p indexmap
dependencies "$err" err -p anyhow -p bytes -p serde_json -p rmp-serde
args=(--edition=2021 --crate-name builders -Cllvm-args=-threads=1 -O -Coverflow-checks=yes)
function libraries() {
    local deps="$out/$1/release/deps" name
    shift
    args+=(-L "dependency=$deps")
    for name in "$@"; do
        files=("$deps/lib$name"-*.rlib)
        test "${#files[@]}" = 1
        test -s "${files[0]}"
        args+=(--extern "$name=${files[0]}")
    done
}
libraries err anyhow bytes rmp_serde serde_json
libraries user indexmap primitive_types
for mode in positive rotated; do
    size=0
    if [[ $mode == rotated ]]; then size=6; fi
    echo "mode=$mode rotation-max-header-size=$size"
    rustc +1.95.0 "${args[@]}" --emit=obj -Csave-temps -Clto=off -Ccodegen-units=3 \
        -Cpasses=argpromotion -Cllvm-args=-rotation-max-header-size="$size" \
        --out-dir "$out/$mode" "$out/src/probe.rs"
done
# Execute only the independent synthetic fixtures. Neither captured ELF runs.
rustc +1.95.0 "${args[@]}" --test -Clto=thin -Ccodegen-units=1 \
    -o "$out/fixtures" "$out/src/probe.rs"
"$out/fixtures" --test-threads=1
