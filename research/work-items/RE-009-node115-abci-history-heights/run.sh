set -eu
d=research/work-items/RE-009-node115-abci-history-heights
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0], capstone.__version__)'
python3 -B "$d/check_history.py" "$@"
for level in 0 3; do
    rustc +1.95.0 --edition=2024 --test -Copt-level="$level" -Coverflow-checks=yes "$d/probe.rs" -o work/height-tests
    work/height-tests
done
