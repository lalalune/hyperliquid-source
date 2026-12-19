set -euo pipefail
d=$(dirname "$0")
rustc +1.95.0 -vV
python3 -c 'import capstone,sys; print(sys.version.split()[0], capstone.__version__)'
python3 -B "$d/check_record.py" "$@"
