#!/usr/bin/env bash
set -euo pipefail
export packet=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
export base=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 TMPDIR="$base"
export CARGO_TARGET_DIR="$base/target"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cc --version |head -1
nm --version |head -1
export role=control objects="$base/control"
cargo +1.95.0 rustc --offline --release --locked -j1 --manifest-path "$packet/harness/Cargo.toml" -- \
    -Clinker="$packet/collect.sh" -Clink-arg=-Wl,--emit-relocs -Csymbol-mangling-version=v0
cp "$CARGO_TARGET_DIR/release/storage_visitors" "$base/control.pie"
deps="$CARGO_TARGET_DIR/release/deps"
args=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$deps")
for pkg in serde rmp_serde ruint; do
    libs=("$deps"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" -eq 1
    args+=(--extern "$pkg=${libs[0]}")
done
trial() {
    export role=$1 objects="$base/$1"
    shift
    echo "$role" "$@"
    rustc +1.95.0 "$packet/harness/lib.rs" -Cembed-bitcode=yes --crate-name storage_visitors \
        --crate-type rlib "${args[@]}" "$@" -o "$base/libstorage_visitors.rlib"
    rustc +1.95.0 "$packet/harness/main.rs" -Clto=thin --extern storage_visitors="$base/libstorage_visitors.rlib" \
        "${args[@]}" "$@" -Clinker="$packet/collect.sh" -Clink-arg=-Wl,--emit-relocs -o "$base/$role.pie"
}
trial typed -Csymbol-mangling-version=v0
trial legacy
for n in 0 1 2 3 4 5 6 7; do trial "legacy$n" "-Cmetadata=sym41-$n";done
du -sh "$base"
