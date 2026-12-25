#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
mkdir -p work
out=$(mktemp -d work/crossing.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys,capstone,elftools; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
sha256sum "$p/sign.rs"
flags=(--remap-path-prefix "$p/l1=l1" --edition 2021 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes -C llvm-args=-threads=1)
for build in first second; do
    dir="$out/$build"
    mkdir "$dir"
    rustc +1.95.0 "${flags[@]}" -C lto=thin --crate-type=staticlib -o "$dir/libsign.a" "$p/sign.rs"
    ar t "$dir/libsign.a" | grep '^libsign.sign.*\.o$' > "$dir/members"
    while read -r obj; do
        ar p "$dir/libsign.a" "$obj" > "$dir/$obj"
    done < "$dir/members"
    unlink "$dir/libsign.a"
done
rustc +1.95.0 "${flags[@]}" --test "$p/sign.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
