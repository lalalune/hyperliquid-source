set -eu
packet=$(dirname "$0")
out=$1
deps=$2
cp "$packet/model.rs" "$packet/test.rs" "$out/"
patch -s -o "$out/vote_global.rs" src/node115-alt-trading-action-serialize/src/vote_global.rs <"$packet/layout.patch"
d=$deps/x86_64-unknown-linux-gnu/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$d" -L dependency="$deps/release/deps" --target x86_64-unknown-linux-gnu)
for name in serde rmp_serde node115_alt_trading_action_serialize; do
    libs=("$d/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
cd "$out"
"${args[@]}" --crate-type=rlib -Clinker-plugin-lto -Cembed-bitcode=yes model.rs
"${args[@]}" -Clto=thin -Clinker=true -Csave-temps -Ccodegen-units=16 \
    -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=225 \
    --extern model=libmodel.rlib test.rs
