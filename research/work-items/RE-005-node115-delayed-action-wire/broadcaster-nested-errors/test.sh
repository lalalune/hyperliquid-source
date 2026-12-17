set -euo pipefail
d=$(dirname "$0")
a=src/action-wire
rustc -Vv
cargo -V
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user.rs,src/user/msgpack.rs,tests/broadcaster_errors.rs}
python3 -B "$d/probe.py" | diff - "$d/target.log"
for profile in '' --release;do
    cargo test --offline --locked --manifest-path "$a/Cargo.toml" $profile
done
