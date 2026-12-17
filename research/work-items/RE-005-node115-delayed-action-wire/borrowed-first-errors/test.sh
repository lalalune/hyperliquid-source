set -euo pipefail
a=src/action-wire
d=research/work-items/RE-005-node115-delayed-action-wire/borrowed-first-errors
rustc -Vv
cargo -V
python3 -V
sha256sum artifacts/node/115/hl-node "$a"/{Cargo.lock,src/user.rs,src/user/msgpack.rs,tests/borrowed_delayed.rs} tools/action_wire_signing_digest_115.py
python3 -B "$d/probe.py" | diff - "$d/target.log"
for profile in '' --release; do
    cargo test --offline --locked --manifest-path "$a/Cargo.toml" $profile
done
