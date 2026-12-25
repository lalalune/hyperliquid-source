set -eu
p=$(dirname "$0")
out=work/i18051/db
mkdir -p "$out"
rustc --version
cargo --version
python3 --version
sha256sum artifacts/node/115/hl-node tools/checksum115.py src/node115-db/{Cargo.lock,src/block_reader/stored_block.rs}
cargo build --offline --locked --manifest-path src/node115-db/Cargo.toml --target-dir "$out"
rustc --edition=2024 "$p/reader.rs" --extern node115_db="$out/debug/libnode115_db.rlib" \
    -L dependency="$out/debug/deps" -o "$out/check-reader"
python3 -B "$p/compare.py" > "$out/words.tsv" 2>"$out/summary"
cat "$out/summary"
sha256sum "$out/words.tsv"
grep '^99 25 ' "$out/words.tsv"
"$out/check-reader" < "$out/words.tsv"
