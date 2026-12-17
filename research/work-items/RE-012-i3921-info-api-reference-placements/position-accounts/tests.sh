set -eo pipefail
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
p=research/work-items/RE-012-i3921-info-api-reference-placements
for crate in node115-risk-candidate-scan info-api; do
 cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
cargo clippy --manifest-path src/info-api/Cargo.toml --offline --locked --no-deps --quiet -- -D warnings
echo 'clippy passed'
for t in "$@"; do echo "$t"; python3 -B "$p/$t.py" | tail -2; done
sha256sum artifacts/node/115/hl-node
