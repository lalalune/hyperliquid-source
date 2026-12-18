set -eu
set -o pipefail
d=research/work-items/RE-009-node115-abci-action-envelope
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0], capstone.__version__)'
python3 -B "$d/measure.py" "$@"
for level in 0 3; do
    rustc +1.95.0 --edition=2021 --test -Copt-level="$level" -Coverflow-checks=yes "$d/probe.rs" -o work/envelope31/tests
    work/envelope31/tests --test-threads=1 --format=terse | sed -E 's/[0-9]+\.[0-9]+s$/<time>/'
done
