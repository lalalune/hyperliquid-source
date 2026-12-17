set -euo pipefail
d=$(dirname "$0")
a=src/action-wire
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc -Vv
cargo -V
ld -v
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user/msgpack.rs,src/rmp_signable.rs} "$d"/bridge.rs
python3 -B "$d/probe.py" | diff - "$d/target.log"
cargo build --locked --offline --release --manifest-path "$a/Cargo.toml"
args=(--edition=2021 -O -C relocation-model=pie -L dependency="$a/target/release/deps" --extern action_wire="$a/target/release/libaction_wire.rlib")
for build in one two;do
    dir=$tmp/$build
    mkdir "$dir"
    rustc "${args[@]}" --crate-type=rlib --emit=obj,link --out-dir "$dir" "$d/bridge.rs"
    ld -shared -Bsymbolic -T "$d/layout.ld" "$dir/bridge.o" -o "$dir/placed.so"
    rustc "${args[@]}" --extern bridge="$dir/libbridge.rlib" "$d/check.rs" -o "$dir/check"
    "$dir/check"
done
(cd "$tmp/one"; readelf -Wr bridge.o; readelf -Wr placed.so; objdump -d -j .body placed.so)
for addr in 0x5f6ec5 0x25e8750 0x22ec540; do
    sed "s/$addr/$(printf '0x%x' "$((addr+16))")/" "$d/layout.ld" >"$tmp/wrong.ld"
    ld -shared -Bsymbolic -T "$tmp/wrong.ld" "$tmp/one/bridge.o" -o "$tmp/one/$addr.so"
done
python3 -B "$d/compare.py" "$tmp/one" "$tmp/two" >"$tmp/result.json"
cat "$tmp/result.json"
diff "$d/result.json" "$tmp/result.json"
