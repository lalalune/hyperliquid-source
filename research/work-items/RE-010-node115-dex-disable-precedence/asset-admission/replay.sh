set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,oracle,admission}.rs} "$p/check.rs"
readelf -wf "$b" | grep -E 'pc=0*(447d760|421a8b0|446bf60|38b3f90|44e59d0)'
readelf -Wr "$b" | grep -E '^0*(64e69b8|64df9f8)'
for r in 447d760:447db37 44e59d0:44e5a9c 421a8b0:421a9cc 38b3f90:38b4089; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
for r in 4575a0:4575d0 434aac:434ab0 7d24a5:7d2512; do
    objdump -s --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
d=$(mktemp -d work/dex-admit.XXXXXX)
base=cb9a79f1d4f819f4add9bdaf461f7b18af00238a
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
build(){ cargo build -q --locked --offline --manifest-path "$1/Cargo.toml" --target-dir "$2" "${@:3}"; }
check(){ rustc --edition 2021 "$p/check.rs" -L dependency="$1/deps" --extern dex_registry="$1/libdex_registry.rlib" -o "$d/check" "${@:2}"; }
build "$d/$s" "$d/base"
if check "$d/base/debug" 2>"$d/before"; then exit 1; fi
grep -m1 'no method named .*check_asset' "$d/before"
build "$s" "$d"
check "$d/debug"
"$d/check" >"$d/results"
build "$s" "$d" --release
check "$d/release" -O
"$d/check" | diff - "$d/results"
cat "$d/results"
cargo test -q --locked --offline --manifest-path "$s/Cargo.toml" --target-dir "$d"
