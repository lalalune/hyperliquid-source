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
base=$d/../address-status-placement
lib=$(rustc --print target-libdir)
lld=$lib/../bin/gcc-ld/ld.lld
"$lld" --version
sha256sum "$lib"/libstd_detect*.rlib "$base/format.rs"
link() {
    "$lld" -shared -z norelro --no-relax -Bsymbolic -T "$1" "$2/variant.o" "$lib"/libstd_detect*.rlib -o "$3"
}
for build in one two;do
    dir=$tmp/$build
    mkdir "$dir"
    rustc --edition=2021 -O -Crelocation-model=pie --crate-type=rlib --out-dir "$dir" "$base/format.rs"
    compile=(rustc "${args[@]}" -Cllvm-args=-simplifycfg-sink-common=false --crate-name variant --extern format="$dir/libformat.rlib" --crate-type=rlib)
    if [[ $build == one ]];then
        sed '/^pub fn evm/,$d' "$base/address.rs" | head -n -2 >"$tmp/before.rs"
        sed -i 's/42 => s.out.extend(\[0xd9, 42\])/n @ (42 | 66) => s.out.extend([0xd9, n as u8])/' "$tmp/before.rs"
        cat "$d/initial.rs" >>"$tmp/before.rs"
        sed -n '/^macro_rules! begin/,$p' "$base/address.rs" >>"$tmp/before.rs"
        "${compile[@]}" --emit=obj -o "$tmp/before.o" "$tmp/before.rs"
        (cd "$tmp"; objdump -dr -j .text.evm before.o)
    fi
    "${compile[@]}" --emit=obj,link --out-dir "$dir" "$d/joined.rs"
    link "$d/layout.ld" "$dir" "$dir/placed.so"
    rustc "${args[@]}" -L dependency="$dir" --extern variant="$dir/libvariant.rlib" "$d/check.rs" -o "$dir/check"
    "$dir/check"
done
(cd "$tmp/one"; objdump -dr -j .text.evm variant.o; readelf -Wr placed.so | grep -E '6500098|5cadd50'; objdump -d -j .evm -j .body placed.so)
for pair in table:455d40 got:64dfa30 binary:25e8220 accelerated:2a31790 key:25e8750;do
    addr=0x${pair#*:}
    sed "s/$addr/$(printf '0x%x' "$((addr+16))")/" "$d/layout.ld" >"$tmp/wrong.ld"
    link "$tmp/wrong.ld" "$tmp/one" "$tmp/one/${pair%:*}.so"
done
python3 -B "$d/compare.py" "$tmp/one" "$tmp/two" >"$tmp/result.json"
cat "$tmp/result.json"
diff "$d/result.json" "$tmp/result.json"
