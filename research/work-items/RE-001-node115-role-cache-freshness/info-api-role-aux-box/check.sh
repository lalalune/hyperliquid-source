set -eu
q=$(dirname "$0")
p=$q/../info-api-role-aux-buffers/compare.py
mkdir -p work/mi-aux-box
# Keep the validated sibling comparator intact. Change only rustc's cold inlining budget.
sed 's/"-Ccodegen-units=1",/"-Cllvm-args=-inline-cold-callsite-threshold=1000", "-Ccodegen-units=1",/' "$p" > work/mi-aux-box/box_compare.py
PYTHONPATH=work/mi-aux-box python3 -B "$q/check.py" "$@"
