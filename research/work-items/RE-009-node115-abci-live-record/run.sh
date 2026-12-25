set -euo pipefail
p=$(dirname "$0")
d=${RECORD_BUILD:-work/abci-live-record}
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0],capstone.__version__)'
for copy in A B; do
    bash "$p/build.sh" "$d/build$copy"
done
python3 -B "$p/compare.py" "$d/buildA" "$d/buildB" "$@"
