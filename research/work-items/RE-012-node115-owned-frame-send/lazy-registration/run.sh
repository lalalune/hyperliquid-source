set -euo pipefail
s=src/node115-owned-frame-send
rustc +1.95.0 -Vv
sha256sum "$s"/{lib.rs,Cargo.lock,tests/deadline.rs,tests/registration.rs}
for mode in dev release; do
    cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --locked --offline --profile "$mode" -- --nocapture --test-threads=1
done
cargo +1.95.0 clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
