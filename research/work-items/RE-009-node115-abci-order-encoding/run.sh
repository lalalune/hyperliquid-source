set -eu
set -o pipefail
p=$(dirname "$0")
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0],capstone.__version__)'
python3 -B "$p/measure_order.py" "$@"
python3 -B "$p/join.py"
for level in 0 3; do
    rustc +1.95.0 --edition=2021 --test -Copt-level="$level" -Coverflow-checks=yes "$p/probe.rs" -o work/envelope31/order-tests
    work/envelope31/order-tests --test-threads=1 --format=terse | sed -E 's/[0-9]+\.[0-9]+s$/<time>/' | sed '${/^$/d;}'
done
