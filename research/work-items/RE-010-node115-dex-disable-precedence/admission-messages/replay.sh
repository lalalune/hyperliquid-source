set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,tables,decimal,oracle,admission}.rs} "$p"/{cases.rs,compare.py}
python3 --version
readelf -SW "$b" | grep -E ' \.(text|rodata) '
readelf -wf "$b" | grep -E 'pc=0*(447d760|1689420|141e3a0)'
readelf -rW "$b" | grep -E '064df6(c8|e8) '
for r in 447d760:447da0f 1689420:168952a; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
for r in 7d24a5:7d2512 43e2f6:43e326 46ea12:46ea26; do
    objdump -s --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b" | sed 's/ *$//'
done
d=$(mktemp -d work/dex-tables.XXXXXX)
base=a19a0fad75812467efcae7fe1b5cf68b2bc7d4d8
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --offline --locked --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 "$p/cases.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep -m1 'no method named .*owned_message' "$d/before.log"
for profile in debug release; do
    flags=()
    opts=()
    if [[ $profile == release ]]; then flags=(--release); opts=(-O); fi
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    cargo build -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    lib="$s/target/$profile"
    rustc --edition 2021 "${opts[@]}" "$p/cases.rs" -L dependency="$lib/deps" --extern dex_registry="$lib/libdex_registry.rlib" -o "$d/run"
    "$d/run" >"$d/$profile"
    sed 's/ $/ <no message>/' "$d/$profile"
    python3 "$p/compare.py" "$b" "$d/$profile"
done
cmp "$d/debug" "$d/release"
