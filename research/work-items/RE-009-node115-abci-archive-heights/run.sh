set -euo pipefail
d=$(dirname "$0")
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0],capstone.__version__)'
python3 -B "$d/verify.py" "$@"
for opt in 0 3; do
    rustc +1.95.0 --edition=2021 --test -Copt-level="$opt" -Coverflow-checks=yes "$d/probe.rs" -o work/dep77/height-tests
    work/dep77/height-tests --test-threads=1 --format=terse | sed -E 's/[0-9]+\.[0-9]+s$/<time>/' | sed '${/^$/d;}'
done
