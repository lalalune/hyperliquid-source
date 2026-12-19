set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 --version
CARGO_TARGET_DIR="$out" cargo +1.95.0 rustc --manifest-path "$here/harness/Cargo.toml" --release --locked --lib -- --emit=obj
ls "$out"/release/deps/by-*.o | head -1 | xargs sha256sum | sed "s|$out|OUT|"
