set -euo pipefail
out=${1:?fresh directory under work/}
mkdir "$out"
r=research/work-items
python3 -B "$r/RE-009-i3910-storage-literals/literals.py" --build-dbcgu "$out/dbcgu"
bash "$r/RE-009-i3910-account-visitor/build.sh" "$out/av"
bash "$r/RE-009-i3910-archive-lookup-writer/build.sh" "$out/alw"
test ! -e work/core13-a
bash "$r/RE-009-i3910-owned-open/build.sh" a
mv work/core13-a "$out/oo"
