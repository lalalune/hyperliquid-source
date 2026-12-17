set -eu
d=$(dirname "$0")
c=src/node115-chain-name-codec
rustc -V
sha256sum "$c/src/lib.rs" "$c/tests/reader.rs" "$c/Cargo.lock"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
cargo test --locked --offline --manifest-path "$c/Cargo.toml" -- --test-threads=1
cargo clippy --locked --offline --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
mkdir -p work
for pass in 1 2; do
    rustc --edition=2021 --crate-type=rlib --crate-name chain -O "$c/src/lib.rs" -o work/libchain.rlib
    rustc --edition=2021 -O "$d/../json-payload-type/probe.rs" --extern node115_chain_name_codec=work/libchain.rlib -o work/chain-key
    sha256sum work/chain-key > "work/key-$pass.sha"
done
cmp work/key-1.sha work/key-2.sha
cat work/key-1.sha
rustc --edition=2021 -O "$d/../json-unit-object/probe.rs" --extern node115_chain_name_codec=work/libchain.rlib -o work/chain-syntax
python3 "$d/replay.py"
