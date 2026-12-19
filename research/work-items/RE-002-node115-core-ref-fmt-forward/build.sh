set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out"
rustc +1.95.0 --version
rustc +1.95.0 --crate-name reffmt --crate-type rlib --edition=2021 -C opt-level=3 -C codegen-units=1 \
    -C overflow-checks=yes -C relocation-model=pic --emit=obj -o "$out/reffmt.o" "$here/reffmt.rs"
sha256sum "$out/reffmt.o"
