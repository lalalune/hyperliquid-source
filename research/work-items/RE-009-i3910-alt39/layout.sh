#!/usr/bin/env bash
set -eu -o pipefail
src=$1
target=$2
d=$target/x86_64-unknown-linux-gnu/release/deps
host=$target/release/deps
out=$3
here=$(dirname "$0")
mkdir "$out"
for crate in alloy_eips alloy_primitives alloy_serde serde tikv_jemallocator; do
    f=$(echo "$d/lib$crate"-*.rlib)
    test -f "$f"
    sha256sum "$f"
    args+=(--extern "$crate=$f")
done
for variant in original retained; do
    dest=$out/$variant
    mkdir "$dest"
    cp "$here/layout.rs" "$dest"
    cp "$src"/transaction.rs "$dest"
    if [[ $variant == original ]]; then
        echo 'pub type Retained = SignedAuthorization;' >> "$dest/transaction.rs"
    else
        (cd "$dest"; patch -p1) < "$here/retained.patch"
        echo 'pub type Retained = SignedAuthorizationWire;' >> "$dest/transaction.rs"
    fi
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 \
        --emit=obj -L "dependency=$d" -L "dependency=$host" -Cllvm-args=-threads=1 \
        "${args[@]}" "$dest/layout.rs" -o "$dest/layout.o"
    nm -AS --size-sort "$dest/layout.o" | grep 'drop_in_place.*TransactionWire' || true
done
