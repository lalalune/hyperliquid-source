set -euo pipefail
j=$(dirname "$0")
s=src/node115-twap-advance
w=$1
python3 "$j/join.py" "$w"
cargo build --manifest-path "$s/Cargo.toml" --release --offline --locked --target-dir "$w/cargo"
cargo test --manifest-path "$s/Cargo.toml" --release --offline --locked --target-dir "$w/cargo" --quiet
rustc -Vv
sha256sum "$s"/{lib,detail,wide,orders}.rs
flags=(--edition 2021 -O --cfg wide -Coverflow-checks=y -Ccodegen-units=1)
rustc "${flags[@]}" --test "$w/joined.rs" -L dependency="$w/cargo/release/deps" \
 --extern node115_twap_advance="$w/cargo/release/libnode115_twap_advance.rlib" -o "$w/test"
"$w/test" --test-threads 1 --show-output
for n in a b; do rustc "${flags[@]}" --emit=obj "$w/joined.rs" -o "$w/$n.o"; done
cmp "$w/a.o" "$w/b.o"
python3 "$j/check.py" "$w" >"$w/trace.log"
tail -3 "$w/trace.log"
