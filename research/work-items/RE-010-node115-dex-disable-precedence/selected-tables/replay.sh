set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,tables,decimal,oracle,admission}.rs,tests/registration_pair.rs}
readelf -wf "$b" | grep -E 'pc=0*(447d760|446bf60|38b3f90|3c42130|3f10940)'
for r in 38b3fca:38b4112 38b41ae:38b4235 446bf60:446bfab 447d771:447d7b9 3c423b1:3c42451 3c42130:3c421d6 3c4224a:3c422f9; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
d=$(mktemp -d work/dex-tables.XXXXXX)
base=78d734c313aea5277c416767d6f15873aa88d461
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --offline --locked --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 --test "$s/tests/registration_pair.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep -m1 'no method named .*indexed_step' "$d/before.log"
for flags in '' '--release'; do
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" $flags
done
cp "$s"/src/registry/{tables,admission}.rs "$d/$s/src/registry/"
sed 's/tables(51)/tables(50)/' "$s/tests/registration_pair.rs" >"$d/$s/tests/registration_pair.rs"
if cargo test -q --locked --offline --manifest-path "$d/$s/Cargo.toml" --test registration_pair selected_keys >"$d/control" 2>&1; then exit 1; fi
grep -A2 'assertion .* failed' "$d/control"
