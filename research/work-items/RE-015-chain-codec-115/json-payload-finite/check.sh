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
archive=$(echo ~/.cargo/registry/cache/*/zmij-1.0.23.crate)
echo "29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b  $archive" | sha256sum -c --status
tmp=$(mktemp -d work/chain-float.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
tar xf "$archive" -C "$tmp"
rustc --edition=2021 -O -C overflow-checks=yes --crate-name zmij --crate-type lib "$tmp/zmij-1.0.23/src/lib.rs" -o "$tmp/libzmij.rlib"
rustc --edition=2021 -O "$d/oracle.rs" --extern zmij="$tmp/libzmij.rlib" -o work/chain-oracle
rustc --edition=2021 -O "$d/../json-unit-object/probe.rs" --extern node115_chain_name_codec=work/libchain.rlib -o work/chain-syntax
python3 -B "$d/replay.py"
# Replay the original exclusions via the compatibility projection, which
# returns None for all typed diagnostics. Keep the original packet intact.
sed 's/assert!(result.is_none());/assert!(node115_chain_name_codec::read_chain_value_with_depth(input, offset, depth).is_none());/' "$d/../json-payload-exponent/probe.rs" > "$tmp/compat.rs"
rustc --edition=2021 -O "$tmp/compat.rs" --extern node115_chain_name_codec=work/libchain.rlib -o work/chain-syntax
for packet in json-payload-exponent json-payload-integer; do
    python3 -B "$d/../$packet/replay.py" > "$tmp/$packet.log"
    grep -E 'matched|^rejected' "$tmp/$packet.log"
done
