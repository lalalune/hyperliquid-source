set -eu
d=$(dirname "$0")
c=src/node115-chain-name-codec
rustc -V
sha256sum "$c/src/lib.rs" "$c/tests/owned.rs" "$c/Cargo.lock"
cargo fmt --manifest-path "$c/Cargo.toml" -- --check
cargo test --locked --offline --manifest-path "$c/Cargo.toml" -- --test-threads=1
cargo clippy --locked --offline --manifest-path "$c/Cargo.toml" --all-targets -- -D warnings
mkdir -p work
for pass in 1 2; do
    rustc --edition=2021 --crate-type=rlib --crate-name chain -O "$c/src/lib.rs" -o work/libchain.rlib
    rustc --edition=2021 -O "$d/probe.rs" --extern node115_chain_name_codec=work/libchain.rlib -o work/chain-json
    sha256sum work/chain-json > "work/json-$pass.sha"
done
cmp work/json-1.sha work/json-2.sha
cat work/json-1.sha
python3 "$d/replay.py"
