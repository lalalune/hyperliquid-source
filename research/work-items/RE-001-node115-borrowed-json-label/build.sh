set -eu
packet=$(dirname "$0")
h=research/work-items/RE-002-i3929-p12-vote-action-pretty-json/harness/src
out=$1
lib=$2
patch -s -o "$out/vote_action.rs" "$h/vote_action.rs" <"$packet/vote_action.patch"
patch -s -o "$out/test.rs" "$h/main.rs" <"$packet/main.patch"
deps=$lib/x86_64-unknown-linux-gnu/release/deps
args=(rustc +1.95.0 -Awarnings -O -Coverflow-checks=yes --edition=2021
      -L dependency="$deps" -L dependency="$lib/release/deps" --target x86_64-unknown-linux-gnu)
for name in serde serde_json tikv_jemallocator node115_alt_trading_action_serialize; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
if test "$3" = direct; then sed -i "s/tag, &value)/tag, value)/" "$out/vote_action.rs"; fi
cd "$out"
"${args[@]}" -Csymbol-mangling-version=v0 -Clto=thin -Clinker=true -Csave-temps -Ccodegen-units=8 \
    -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=225 test.rs
