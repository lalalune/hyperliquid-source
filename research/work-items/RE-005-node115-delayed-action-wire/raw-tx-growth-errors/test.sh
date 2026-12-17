set -euo pipefail
d=$(dirname "$0")
a=src/action-wire
rustc -Vv
cargo -V
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user.rs,src/user/msgpack.rs,tests/raw_tx_growth.rs}
python3 -B "$d/probe.py" | diff - "$d/target.log"
for profile in '' --release;do
    cargo test --test raw_tx_growth --test broadcaster_growth --test signed_envelopes --offline --locked --manifest-path "$a/Cargo.toml" $profile
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed "s|../../../research/|$PWD/research/|; s/WriteFailure::Data(e) => \[1u64 << 63, 1/WriteFailure::Data(e) => [1u64 << 63, 0/" "$a/tests/raw_tx_growth.rs" > "$tmp/wrong.rs"
cargo build --offline --locked --release --manifest-path "$a/Cargo.toml"
rustc --edition=2021 --test "$tmp/wrong.rs" -L dependency="$a/target/release/deps" --extern action_wire="$a/target/release/libaction_wire.rlib" -o "$tmp/wrong"
if "$tmp/wrong" > "$tmp/negative"; then exit 1; fi
grep -F 'assertion `left == right` failed' "$tmp/negative"
echo 'data-as-marker mutation rejected'
