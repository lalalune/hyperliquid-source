set -euo pipefail
d=$(dirname "$0")
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0], capstone.__version__)'
python3 -B "$d/check_array.py" "$@"
out=$(mktemp -d work/root-array.XXXXXX)
for opt in 0 3; do
    rustc +1.95.0 --edition=2024 -Coverflow-checks=true -Copt-level="$opt" --test "$d/fixed.rs" -o "$out/test"
    "$out/test" --test-threads=1 --quiet | sed -E 's/finished in .*$/finished/'
done
