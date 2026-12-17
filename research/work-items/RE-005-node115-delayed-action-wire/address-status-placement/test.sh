set -euo pipefail
d=$(dirname "$0")
a=src/action-wire
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc -Vv
cargo -V
ld -v
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user/msgpack.rs,src/rmp_signable.rs} "$d"/*.rs
python3 -B "$d/probe.py" | diff - "$d/target.log"
python3 -B "$d/../broadcaster-nested-errors/probe.py" | diff - "$d/../broadcaster-nested-errors/target.log"
cargo build --locked --offline --release --manifest-path "$a/Cargo.toml"
args=(--edition=2021 -O -C relocation-model=pie -L dependency="$a/target/release/deps" --extern action_wire="$a/target/release/libaction_wire.rlib")
for build in one two;do
    dir=$tmp/$build
    mkdir "$dir"
    rustc --edition=2021 -O -Crelocation-model=pie --crate-type=rlib --emit=obj,link --out-dir "$dir" "$d/format.rs"
    rustc "${args[@]}" -Cllvm-args=-simplifycfg-sink-common=false --crate-name variant --extern format="$dir/libformat.rlib" --crate-type=rlib --emit=obj,link --out-dir "$dir" "$d/address.rs"
    ld -shared -Bsymbolic -T "$d/layout.ld" "$dir/variant.o" "$dir/format.o" -o "$dir/placed.so"
    rustc "${args[@]}" -L dependency="$dir" --extern variant="$dir/libvariant.rlib" "$d/check.rs" -o "$dir/check"
    "$dir/check"
done
(cd "$tmp/one"; objdump -dr -j .text.address variant.o; readelf -Wr placed.so | grep 2eabb50; objdump -d -j .address -j .body placed.so)
for pair in 64e4cb8:64e4d08 25e8750:25e8750 5f3c3c:5f3c3c; do
    base=0x${pair%:*}
    sed "s/$base/$(printf '0x%x' "$((base+16))")/" "$d/layout.ld" >"$tmp/wrong.ld"
    ld -shared -Bsymbolic -T "$tmp/wrong.ld" "$tmp/one/variant.o" "$tmp/one/format.o" -o "$tmp/one/0x${pair#*:}.so"
done
python3 -B "$d/compare.py" "$tmp/one" "$tmp/two" >"$tmp/result.json"
cat "$tmp/result.json"
diff "$d/result.json" "$tmp/result.json"
