set -euo pipefail
p=$(dirname "$0")
s=src/dex-registry
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
cargo -V
objdump --version | head -1
sha256sum "$b" "$s"/{Cargo.lock,src/registry.rs,src/registry/{asset,tables,decimal,oracle,admission}.rs,tests/registration_pair.rs}
sha256sum "$p"/{cases.rs,compare.py}
python3 -V
readelf -SW "$b" | grep ' .text '
readelf -wf "$b" | grep -E 'pc=0*(2c46270|4469de0|3d71740|37c3570)'
readelf -Wr "$b" | grep -E '^0*64e7c28 '
for r in 2c46c8e:2c46d28 4469eca:4469ed3 4469fd1:446a000 446a0b4:446a21c 3d71740:3d71a56; do
    objdump -dw -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$b"
done
d=$(mktemp -d work/dex-input.XXXXXX)
base=92adab7137e5e3aedda9ec4b28552e28ba356520
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$d"
cargo build -q --offline --locked --manifest-path "$d/$s/Cargo.toml" --target-dir "$d/base"
if rustc --edition 2021 "$p/cases.rs" -L dependency="$d/base/debug/deps" --extern dex_registry="$d/base/debug/libdex_registry.rlib" -o "$d/before" 2>"$d/before.log"; then exit 1; fi
grep -m1 'unresolved import .*collect_ring_collateral' "$d/before.log"
for profile in debug release; do
    flags=()
    opts=()
    if [[ $profile == release ]]; then flags=(--release); opts=(-O); fi
    cargo test -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    cargo build -q --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}"
    lib="$s/target/$profile"
    rustc --edition 2021 "${opts[@]}" "$p/cases.rs" -L dependency="$lib/deps" --extern dex_registry="$lib/libdex_registry.rlib" -o "$d/run"
    python3 "$p/compare.py" "$b" "$d/run"
done
