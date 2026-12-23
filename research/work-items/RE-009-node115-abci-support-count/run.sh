set -euo pipefail
p=$(dirname "$0")
d=$(mktemp -d work/support-count.XXXXXX)
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0],capstone.__version__)'
rust=(rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes)
for copy in A B; do
  mkdir "$d/$copy"
  "${rust[@]}" --emit=obj -Clto=thin -Ccodegen-units=8 -Cllvm-args=-import-instr-limit=65 \
    "$p/boundary.rs" --out-dir "$d/$copy"
  mkdir "$d/$copy/prune"
  "${rust[@]}" --emit=obj --cfg prune -Clto=thin -Ccodegen-units=6 -Cllvm-args=-import-instr-limit=65 \
    "$p/boundary.rs" --out-dir "$d/$copy/prune"
done
"${rust[@]}" --test "$p/boundary.rs" -o "$d/tests"
"$d/tests" --test-threads=1
python3 -B "$p/compare.py" "$d/A" "$d/B" "$@"
