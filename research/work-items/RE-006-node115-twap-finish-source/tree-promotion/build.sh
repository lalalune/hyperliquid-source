set -eu
for build in a b; do
    cargo rustc --offline --locked --release --manifest-path "$(dirname "$0")/Cargo.toml" \
        --target-dir "$1/$build" -j4 --bin promote -- -Csave-temps
done
