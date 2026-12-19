#!/bin/bash
set -euo pipefail
d=${1:?fresh directory}
mkdir -p "$d"
p=research/work-items/RE-004-fees-user-pair
h=research/work-items/RE-004-node115-token-info-writers/harness
rustc +1.95.0 -Vv
cargo +1.95.0 build --offline --locked -j5 --release -p token_info_bin -p token_info --features chrono/alloc \
    --manifest-path "$h/Cargo.toml" --target-dir "$d/deps" >"$d/cargo.log" 2>&1
# Reuse the repository's address, map and defaulted rate types.
q=research/work-items/RE-008-alt-pair-contexts/harness/l/src
{
    echo '#![allow(non_snake_case)]'
    sed -n '2,81p;105,161p' "$q/lib.rs"
    sed -n '4,/^#\[cfg(test)\]/p' research/work-items/RE-004-fees-trial-reader/model.rs | sed '/^#\[cfg(test)\]/d'
    cat "$p/row.rs"
} >"$d/model.rs"
sha256sum "$d/model.rs"
libs=$d/deps/release/deps
args=(--edition 2021 -O -Coverflow-checks=yes -L "dependency=$libs" -Csymbol-mangling-version=v0)
for dep in serde tikv_jemallocator chrono rmp_serde; do
    files=("$libs/lib$dep-"*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    args+=(--extern "$dep=${files[0]}")
done
for key in record outer; do
    src=$d/model.rs
    units=16
    if [ "$key" = record ]; then units=4; fi
    if [ "$key" = outer ]; then
        sed 's/rename = "UserState"/rename = "UserState", expecting = "struct UserState"/' "$src" > "$d/outer.rs"
        src=$d/outer.rs
    fi
    dest=$d/$key/x86_64-unknown-linux-gnu/release/deps
    mkdir -p "$dest"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=$units --crate-name model --crate-type rlib -Cembed-bitcode=yes -o "$dest/libmodel.rlib" "$src"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=$units --crate-name fee -Clto=thin -Csave-temps -Clinker=true --out-dir "$dest" --extern model="$dest/libmodel.rlib" "$p/entry.rs"
    echo "$key done"
done

p=research/work-items/RE-001-node115-l1-fee-tracker
# Preserve the original relative path depth of the scratch harness.
tmp=$(mktemp -d work/fee-switch.XXXXXX)
sed -e 's/runs="first second"/runs=first/' -e "s|^out=.*|out=$tmp|" "$p/build.sh" > "$tmp/tracker.sh"
bash "$tmp/tracker.sh" tracker >"$d/tracker.log" 2>&1
root=$(cat "$tmp/first.path")
mkdir -p "$d/tracker/x86_64-unknown-linux-gnu"
ln -s "$(realpath "$root/release")" "$d/tracker/x86_64-unknown-linux-gnu/release"
