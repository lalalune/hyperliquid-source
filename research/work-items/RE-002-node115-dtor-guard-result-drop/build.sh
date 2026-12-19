set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-work/dtor-guard-result-drop}
mkdir -p "$out"
rustc +1.95.0 --version
rustc +1.95.0 --crate-name dg --crate-type rlib --edition=2021 -C opt-level=3 -C codegen-units=1 \
    -C overflow-checks=yes -C relocation-model=pic --emit=obj -o "$out/dg.o" "$here/lib.rs"
sha256sum "$out/dg.o"
