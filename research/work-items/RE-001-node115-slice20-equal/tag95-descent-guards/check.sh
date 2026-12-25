set -eu
d=$(dirname "$0")
p=$d/../tag95-order-records
sha256sum "$d"/../tag95-{records/replay,order-edges/edges,order-records/replay,order-cursors/check}.py
# Build both symbols and the order evaluator's synthetic runners.
. <(sed '2d; /^python3 -Bu /d; /rustc .*model.rs/s|rustc |rustc --remap-path-prefix="$tmp=work/guard95" |' "$p/check.sh")
rustc --edition=2024 --crate-type lib -O --emit=obj "$tmp/probe.rs" -o "$tmp/b.o"
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o probe.rs)
python3 -Bu "$d/check.py" "$tmp/a.o"
