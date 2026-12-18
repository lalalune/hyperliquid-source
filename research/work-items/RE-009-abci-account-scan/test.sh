set -eu
d=$(dirname "$0")
out=$(mktemp -d work/ta2.XXXXXX)
rustc +1.95.0 --edition=2024 --crate-type=rlib "$d/up.rs" --out-dir "$out"
rustc +1.95.0 --edition=2024 --test "$d/tests.rs" --extern up="$out/libup.rlib" -o "$out/cases"
"$out/cases" --test-threads=1
