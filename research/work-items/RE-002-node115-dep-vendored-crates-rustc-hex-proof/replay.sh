#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
root=$PWD
mkdir -p work
d=$(mktemp -d "$root/work/rustc-hex.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
cd "$d"
cache=${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f
r=(rustc +1.95.0 --edition=2018 --target x86_64-unknown-linux-gnu -O -Ccodegen-units=1 -Coverflow-checks=yes --cap-lints allow)
rustc +1.95.0 --version
ld -v
for crate in rustc-hex-2.1.0 anyhow-1.0.86; do
    cp "$cache/$crate.crate" .
done
sha256sum -c - <<'SUM'
3e75f6a532d0fd9f7f13144f392b6ad56a32696bfcd9c78f797f16bbb6f072d6  rustc-hex-2.1.0.crate
b3d1d046238990b9cf5bcde22a3fb3584ee5cf65fb2765f454ed428c7a0063da  anyhow-1.0.86.crate
SUM
for file in *.crate; do tar -xzf "$file"; done
cp "$p/probe.rs" .
lib=("${r[@]}" --crate-type=rlib --cfg 'feature="std"')
"${lib[@]}" --crate-name rustc_hex rustc-hex-2.1.0/src/lib.rs
build() {
    local out=$1
    shift
    "${lib[@]}" --crate-name anyhow "$@" anyhow-1.0.86/src/lib.rs
    "${r[@]}" --crate-type=lib --extern rustc_hex=librustc_hex.rlib \
        --extern anyhow=libanyhow.rlib --emit=obj probe.rs -o "$out"
}
build negative.o
build probe.o --cfg std_backtrace
python3 -B "$p/check.py" "$root"
