set -eu
d=$(dirname "$0")
p=$d/../tag95-order-records
r=$d/../tag95-order-cursors
sha256sum "$p"/{check.sh,run.rs,replay.py} "$r"/{order.rs,check.py} "$d"/../tag95-records/replay.py
objdump --version | head -1
# Use the exact preceding build, then invoke its replay from edges.py.
. <(sed '2d; /^python3 -Bu /d' "$p/check.sh")
rustc --edition=2024 --crate-type lib -O --emit=obj "$tmp/probe.rs" -o "$tmp/b.o"
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o probe.rs)
python3 -Bu "$d/edges.py" "$tmp/a.o"
