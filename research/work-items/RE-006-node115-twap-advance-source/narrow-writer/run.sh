set -euo pipefail
p=$(dirname "$0")
w=$1
mkdir -p "$w"
flags=(--edition=2021 -O -Coverflow-checks=y -Ccodegen-units=1)
rustc "${flags[@]}" --cfg rows "$p/writer.rs" -o "$w/rows"
python3 "$p/../start-detail/check.py" "$w/rows" >"$w/oracle.log"
tail -3 "$w/oracle.log"
for n in a b; do rustc "${flags[@]}" --crate-type lib --emit=obj "$p/writer.rs" -o "$w/$n.o"; done
cmp "$w/a.o" "$w/b.o"
python3 "$p/check.py" "$w" >"$w/trace.log"
tail -1 "$w/trace.log"
