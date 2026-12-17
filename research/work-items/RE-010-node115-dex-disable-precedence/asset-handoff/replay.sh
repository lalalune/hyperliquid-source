set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
f=research/work-items/l1-shared-decimal-amount-scaler-115/scaler_cases.tsv
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b
4cd3f6ef4d9c7eb1756352e91e1682d4daca3f6b84bf7af38358636680d3563a  $f" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,decimal,oracle,admission}.rs,tests/registration_pair.rs} "$p/check.rs" "$p"/../asset-text/{Cargo.lock,check.rs}
readelf -wf "$b" | grep -E 'pc=0*(447d760|446bf60|38b3f90|3c42130|3f10940)'
for r in 38b404e:38b4112 38b41ae:38b4235 446bf60:446bfab 446c0bc:446c1dc 3c42130:3c421d6 3c4224a:3c422f9; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
d=$(mktemp -d work/dex-handoff.XXXXXX)
base=b316acff97f5b40ba85fbf3a1f18d96b899006fe
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --offline --locked --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 --test "$s/tests/registration_pair.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep -m1 'unresolved imports.*AssetRequest' "$d/before.log"
for profile in debug release; do
    flags=()
    opt=()
    if [[ $profile == release ]]; then flags=(--release); opt=(-O); fi
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    cargo build -q --locked --offline --manifest-path "$p/../asset-text/Cargo.toml" --target-dir "$d" "${flags[@]}"
    lib="$d/$profile/deps"
    args=()
    for name in dex_registry rust_decimal node115_f64_decimal; do
        paths=("$lib"/lib"$name"-*.rlib)
        args+=(--extern "$name=${paths[0]}")
    done
    rustc --edition 2021 --test "$p/check.rs" "${opt[@]}" -L dependency="$lib" "${args[@]}" -o "$d/check"
    "$d/check" --exact full_request --nocapture --quiet >"$d/$profile.log"
    grep '^case ' "$d/$profile.log" >"$d/$profile.tsv"
    test "$(wc -l <"$d/$profile.tsv")" = 252
    sha256sum <"$d/$profile.tsv"
done
cmp "$d/debug.tsv" "$d/release.tsv"
cat "$d/debug.tsv"
