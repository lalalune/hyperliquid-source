set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out"
rustc +1.95.0 --version
rustc +1.95.0 --crate-name key --crate-type bin --edition=2021 -C opt-level=3 -C codegen-units=1 \
    -C overflow-checks=yes -C relocation-model=pie --emit=obj -o "$out/key.o" "$here/key.rs"
sha256sum "$out/key.o"
