set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
out=$1
mkdir "$out"
rustc -V
python3 -V
ar --version | head -1
sha256sum "$s"/{lib,native_filter,dispatch}.rs "$q"/{root.rs,layout.patch,compare.py} "$q"/../dispatch-drain/check.py
cp "$s"/{lib,native_filter,dispatch}.rs "$out/"
patch -s "$out/dispatch.rs" < "$q/layout.patch"
cat "$q/root.rs" >> "$out/lib.rs"
rustc --edition=2024 --crate-type=rlib --crate-name dispatch_test "$out/lib.rs" -O -Ccodegen-units=16 -o "$out/test.rlib"
(cd "$out" && ar x test.rlib)
python3 -B "$q/compare.py" "$out"
