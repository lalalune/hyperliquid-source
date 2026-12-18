#!/usr/bin/env bash
set -eu
out=work/"${1:?fresh directory name}"
mkdir "$out"
rust=(rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu --crate-name probe
      -Copt-level=3 -Csymbol-mangling-version=v0 -Coverflow-checks=yes)
src=$(dirname "$0")/probe.rs
"${rust[@]}" --crate-type lib --emit=obj "$src" -o "$out/probe.o"
"${rust[@]}" --test "$src" -o "$out/test"
"$out/test"
mkdir "$out/control"
sed '/^#\[cfg(test)\]/,$d' "$src" | sed 's/type WordBlock = \[u64; 23\]/type WordBlock = [u64; 22]/' >"$out/control/probe.rs"
"${rust[@]}" --crate-type lib --emit=obj "$out/control/probe.rs" -o "$out/control/probe.o"
