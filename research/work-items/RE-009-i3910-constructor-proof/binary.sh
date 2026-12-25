#!/usr/bin/env bash
set -euo pipefail
dep=$(cd "$1/release/deps" && pwd)
src=$(cd "$2" && pwd)
mkdir -p "$3"
out=$(cd "$3" && pwd)
export TMPDIR=$out RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true
unset RUSTC_BOOTSTRAP
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$dep" -L "dependency=$out")
for lib in db_router shard_router node115_db tikv_jemallocator; do
  libs=("$dep"/lib"$lib"-*.rlib)
  test "${#libs[@]}" -eq 1
  flags+=(--extern "$lib=${libs[0]}")
done
if [[ "$4" = *v0* ]]; then flags+=(-Csymbol-mangling-version=v0); fi
if [[ "$4" = *private* ]]; then flags+=(--cfg local); fi
cd "$out"
if [[ "$4" != *private* ]]; then
    rustc +1.95.0 "${flags[@]}" --crate-name db --crate-type rlib -Cembed-bitcode=yes "$src/db/src/lib.rs" -o libdb.rlib
    flags+=(--extern db="$out/libdb.rlib")
fi
unit=entry
if [[ "$4" = *reverse* ]]; then unit=reverse; fi
cp "$src/$unit.rs" entry.rs
for crate in archive_index state_tables; do
    if [[ "$4" = *rlib* && "$crate" = state_tables ]]; then
        rustc +1.95.0 "${flags[@]}" --crate-name "$crate" --crate-type rlib -Cembed-bitcode=yes "$src/$crate.rs" -o "lib$crate.rlib"
        flags+=(--extern "$crate=$out/lib$crate.rlib")
    else
        printf '#[path = "%s/%s.rs"]\nmod %s;\n' "$src" "$crate" "$crate" >>entry.rs
    fi
done
rustc +1.95.0 "${flags[@]}" --crate-name inspection -Clto=thin -Csave-temps entry.rs -o inspection
