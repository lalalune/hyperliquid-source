set -euo pipefail
out=${1:?fresh directory under work/}
bash research/work-items/RE-009-i3910-storage-literals/build.sh "$out"
python3 -B research/work-items/RE-009-i3910-storage-relro/relro.py --build-remap "$out"
