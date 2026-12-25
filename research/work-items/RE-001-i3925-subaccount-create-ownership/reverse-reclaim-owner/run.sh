set -euo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership
d=$p/reverse-reclaim-owner
for i in reverse-insert reverse-readback reverse-growth reverse-reclaim; do
 (cd "$p/$i" && sha256sum -c MANIFEST.sha256)
done
for i in reverse-insert reverse-readback reverse-growth; do
 bash "$p/$i/dump.sh" | cmp - "$p/$i/raw.txt"
done
tmp=$(mktemp -d)
for i in 1 2; do
 rustc --edition=2021 -O "$p/reverse-reclaim/reclaim.rs" -o "$tmp/r$i"
done
cmp "$tmp/r1" "$tmp/r2"
python3 -B "$d/owner.py" "$tmp/r1" | cmp - "$d/offline.log"
