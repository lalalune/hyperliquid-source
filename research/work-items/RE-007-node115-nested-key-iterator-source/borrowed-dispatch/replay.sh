set -euo pipefail
q=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
out=$1
mkdir "$out"
rustc -V
python3 -V
ar --version | head -1
sha256sum "$s"/{lib,native_filter,dispatch}.rs "$q"/{root.rs,compare.patch} "$q"/../{dispatch-drain/check.py,dispatch-link/compare.py,deferred-growth/trace.py}
cp "$s"/{lib,native_filter,dispatch}.rs "$out/"
cat "$q/root.rs" >> "$out/lib.rs"
rustc --edition=2024 --crate-type=rlib --crate-name dispatch_test "$out/lib.rs" -O -Ccodegen-units=16 -o "$out/test.rlib"
(cd "$out" && ar x test.rlib)
patch -s -o "$out/compare.py" "$q/../dispatch-link/compare.py" < "$q/compare.patch"
python3 -B "$out/compare.py" "$out" "$q"
