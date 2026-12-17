set -eu
d=$(dirname "$0")
s=src/node115-bridge-request-abi
t=$(mktemp -d work/ringcollect.XXXXXX)
trap 'rm -rf "$t"' EXIT
rustc -Vv
sha256sum "$s"/{Cargo.lock,src/*.rs} "$d"/collect.rs
rustfmt --edition 2021 --check "$d"/collect.rs
rustc --edition=2021 --crate-name node115_bridge_request_abi --crate-type rlib -O "$s/src/lib.rs" -o "$t/libabi.rlib"
build() {
    rustc --edition=2021 --extern node115_bridge_request_abi="$t/libabi.rlib" "$d/collect.rs" "$@"
}
build -O --crate-type lib --emit=obj -o "$t/plain.o"
nm -S "$t/plain.o" | grep collect_rows
for i in 1 2; do
    build -O -Clto=fat --crate-type cdylib -o "$t/$i.so"
done
build --cfg probe -O -Clto=fat -o "$t/probe"
python3 -Bu "$d/replay.py" "$t"
