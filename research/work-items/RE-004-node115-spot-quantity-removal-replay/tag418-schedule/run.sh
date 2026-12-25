set -euo pipefail
q=$(dirname "$0")
c=src/node115-spot-scalar-conversions
b=artifacts/node/115/hl-node
w=$(mktemp -d work/signal.XXXXXX)
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
python3 -V
objdump --version | head -1
python3 -B "$q/aggregate.py" > "$w/rows" 2>"$w/sites" || { cat "$w/sites" >&2; exit 1; }
cat "$w/sites"
sha256sum < "$w/rows"
head -1 "$w/rows"
awk '{print $12}' "$w/rows" | sort | uniq -c
for i in 1 2; do
 rustc --edition=2024 --crate-name spot --crate-type lib -O "$c/src/lib.rs" -o "$w/libspot.rlib"
 rustc --edition=2024 -O "$q/check.rs" --extern spot="$w/libspot.rlib" -o "$w/check"
 "$w/check" < "$w/rows" > "$w/$i"
done
cmp "$w/1" "$w/2"
cat "$w/1"
for field in diagnostics amount fixed; do
 python3 - "$w/rows" "$field" > "$w/bad" <<'PY'
import sys
rows = open(sys.argv[1]).readlines()
index = next(i for i,line in enumerate(rows) if line.split()[5] == "1" and
             line.split()[11].count(",") == 5)
r = rows[index].split()
if sys.argv[2] == "diagnostics":
    r[11] = ",".join(reversed(r[11].split(",")))
else:
    k = 96 if sys.argv[2] == "amount" else 112
    r[8] = r[8][:k] + ("%x" % (1 ^ int(r[8][k],16))) + r[8][k+1:]
rows[index] = " ".join(r) + "\n"
print("".join(rows),end="")
PY
 if "$w/check" < "$w/bad" > "$w/err" 2>&1; then exit 1; fi
 echo "rejected $field"
 grep -E "overflow order|running row" "$w/err"
done
for range in 2d3038f:2d30431 2d30640:2d307a2; do
 objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
