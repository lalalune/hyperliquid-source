set -eu
test $# -ge 1 || { echo "usage: build.sh TARGET_DIR [cargo args]" >&2; exit 2; }
target=$1; shift
mkdir -p "$target"
target=$(cd "$target" && pwd)
cd "$(dirname "$0")"
rm -f "$target"/release/deps/frames* "$target"/release/deps/*net_utils*
CARGO_TARGET_DIR=$target RUSTFLAGS="-Csave-temps" cargo +1.95.0 rustc --release --locked --offline "$@"
