set -euo pipefail
p=$(dirname "$0")
w=$1
s=src/node115-twap-advance
mkdir -p "$w"
rustc -Vv
cargo test --manifest-path "$s/Cargo.toml" --release --offline --locked --target-dir "$w/cargo" --quiet
cargo build --manifest-path "$s/Cargo.toml" --release --offline --locked --target-dir "$w/cargo"
for v in narrow wide; do
    d=$w/$v
    python3 "$p/build.py" "$d" "$v"
    flags=(--edition 2021 -O --cfg "$v" -Coverflow-checks=y -Ccodegen-units=16)
    rustc "${flags[@]}" --test "$d/joined.rs" -L dependency="$w/cargo/release/deps" \
      --extern node115_twap_advance="$w/cargo/release/libnode115_twap_advance.rlib" -o "$d/test"
    "$d/test" --test-threads 1
    for i in a b; do
        mkdir -p "$d/$i"
        rustc "${flags[@]}" --crate-type=rlib "$d/joined.rs" -o "$d/$i/libjoined.rlib"
    done
    cmp "$d/a/libjoined.rlib" "$d/b/libjoined.rlib"
done
python3 "$p/check.py" "$w" >"$w/trace.log"
