set -eo pipefail
p=research/work-items/RE-006-i3915
mkdir -p work/i60t
rustc +1.95.0 --edition 2024 --crate-type=rlib "$p-trailing-text/amount.rs" -o work/i60t/libamount.rlib
for d in "$p-perp-rows" "$p-trailing-text"; do
 (cd "$d" && sha256sum -c MANIFEST.sha256)
 rustc +1.95.0 --edition 2024 -Coverflow-checks=yes --extern amount=work/i60t/libamount.rlib --test "$d/trailing.rs" -o work/i60t/test
 work/i60t/test
done
python3 "$p-trailing-text/compare.py" |diff -u "$p-trailing-text/offline.log" -
python3 "$p-perp-rows/rows.py" |diff -u "$p-perp-rows/offline.log" -
echo PASS
