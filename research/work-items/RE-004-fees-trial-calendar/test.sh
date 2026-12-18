set -euo pipefail
p=$(dirname "$0")
d=work/fees-trial-nested
rustc +1.95.0 --edition 2021 -O -Coverflow-checks=yes -Clto=thin --test "$p/check.rs" \
    -L dependency="$d/deps/release/deps" --extern model="$d/a/libmodel.rlib" -o "$d/check"
"$d/check" --test-threads=1 --nocapture |sed -e 's/; finished in .*//' -e '/^$/d'
