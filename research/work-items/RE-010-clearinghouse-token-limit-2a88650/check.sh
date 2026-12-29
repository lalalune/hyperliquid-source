#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
node=$(realpath -- "${1:-/tmp/neon_758_hl/hl-node}")
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$here/.check.XXXXXXXX")
export TMPDIR="$work"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
pinned=/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc
if [[ -x $pinned ]]; then
    compiler=${RUSTC:-$pinned}
else
    compiler=${RUSTC:-rustc}
fi
version=$(nice -n 15 "$compiler" --version)
echo "$version"
[[ $version == 'rustc 1.95.0 (59807616e 2026-04-14)' ]]
[[ $(nice -n 15 "$compiler" -vV) == *'host: x86_64-unknown-linux-gnu'* ]]
compile() {
    nice -n 15 "$compiler" --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=16 "$here/src/main.rs" "$@"
}
compile --emit=obj
compile --test -o tests
./tests --test-threads=1 --color never | sed -E 's/; finished in [0-9.]+s$//; /^$/d'
python3 -B "$here/compare.py" "$node" main.*.rcgu.o
