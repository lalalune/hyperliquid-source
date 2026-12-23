set -eu
p=research/work-items/RE-010-node115-i3924-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 --edition=2021 "$p/route.rs" -o work/i3924-b
python3 "$p/check.py" work/i3924-b > work/i3924-b.log
diff -u "$p/offline.log" work/i3924-b.log
