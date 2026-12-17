set -euo pipefail
d=$(dirname "$0")
a=src/action-wire
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc -Vv
cargo -V
ld -v
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user/msgpack.rs,src/rmp_signable.rs} "$d"/variant.rs
python3 -B "$d/../broadcaster-nested-errors/probe.py" | diff - "$d/../broadcaster-nested-errors/target.log"
cargo build --locked --offline --release --manifest-path "$a/Cargo.toml"
args=(--edition=2021 -O -C relocation-model=pie -L dependency="$a/target/release/deps" --extern action_wire="$a/target/release/libaction_wire.rlib")
patch -s -o "$tmp/variant.rs" "$d/variant.rs" <"$d/enum.diff"
rustc "${args[@]}" --crate-type=rlib --emit=obj --out-dir "$tmp" "$tmp/variant.rs"
(cd "$tmp"; objdump -dr -j .text.variant variant.o) | sed '1d' | sed 's/[[:space:]]*$//' | diff - "$d/enum.log"
rustc "${args[@]}" --crate-type=rlib --emit=obj --out-dir "$tmp" "$d/variant.rs"
(cd "$tmp"; objdump -dr -j .text.variant variant.o)
for build in one two;do
    dir=$tmp/$build
    mkdir "$dir"
    rustc "${args[@]}" -Cllvm-args=-simplifycfg-sink-common=false --crate-type=rlib --emit=obj,link --out-dir "$dir" "$d/variant.rs"
    ld -shared -Bsymbolic -T "$d/layout.ld" "$dir/variant.o" -o "$dir/placed.so"
    rustc "${args[@]}" --extern variant="$dir/libvariant.rlib" "$d/check.rs" -o "$dir/check"
    "$dir/check"
done
ld -shared -Bsymbolic -T "$d/initial.ld" "$tmp/one/variant.o" -o "$tmp/one/initial.so"
(cd "$tmp/one"; objdump -d -j .body initial.so) | sed -n '/^Disassembly of section .body:/,$p' | sed 's/[[:space:]]*$//' | diff - "$d/initial.log"
(cd "$tmp/one"; readelf -Wr variant.o; readelf -Wr placed.so; objdump -d -j .body placed.so)
for addr in 0x5eac0a 0x5eac0d 0x5ed201 0x2277b70 0x25e7670 0x25e8750 0x298c640; do
    delta=16
    if [[ $addr == 0x5eac0a ]];then delta=-16;fi
    sed "s/$addr/$(printf '0x%x' "$((addr+delta))")/" "$d/layout.ld" >"$tmp/wrong.ld"
    ld -shared -Bsymbolic -T "$tmp/wrong.ld" "$tmp/one/variant.o" -o "$tmp/one/$addr.so"
done
python3 -B "$d/compare.py" "$tmp/one" "$tmp/two" >"$tmp/result.json"
cat "$tmp/result.json"
diff "$d/result.json" "$tmp/result.json"
