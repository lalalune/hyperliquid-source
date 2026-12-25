set -euo pipefail
q=$(dirname "$0")
c=src/node115-spot-scalar-conversions
b=artifacts/node/115/hl-node
w=$(mktemp -d work/signal.XXXXXX)
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -Vv
python3 -V
objdump --version | head -1
python3 -B "$q/oracle.py" > "$w/rows"
sha256sum < "$w/rows"
head -1 "$w/rows"
for i in 1 2; do
 rustc --edition=2024 --crate-name spot --crate-type lib -O "$c/src/lib.rs" -o "$w/libspot.rlib"
 rustc --edition=2024 -O "$q/check.rs" --extern spot="$w/libspot.rlib" -o "$w/check"
 "$w/check" < "$w/rows" > "$w/$i"
done
cmp "$w/1" "$w/2"
cat "$w/1"
for field in 128 running queue; do
 python3 - "$w/rows" "$field" > "$w/bad" <<'PY'
import sys
rows = open(sys.argv[1]).readlines()
r = rows[0].split()
if sys.argv[2] in ("running", "queue"):
    col = 8 if sys.argv[2] == "running" else 9
    index = next(i for i,line in enumerate(rows) if line.split()[col] != "-" and
                 (col == 9 or line.split()[5] == "1"))
    r = rows[index].split()
    k = 128 if col == 8 else 16
    r[col] = r[col][:k] + ("%x" % (1 ^ int(r[col][k],16))) + r[col][k+1:]
else:
    index = next(i for i,line in enumerate(rows) if line.split()[5] == "2")
    r = rows[index].split()
    k = 2*int(sys.argv[2])
    r[-1] = r[-1][:k] + ("%x" % (1 ^ int(r[-1][k],16))) + r[-1][k+1:]
rows[index] = " ".join(r) + "\n"
print("".join(rows),end="")
PY
 if "$w/check" < "$w/bad" > "$w/err" 2>&1; then exit 1; fi
 grep -E "record byte $field|$field row" "$w/err"
done
for range in 2d31122:2d31142 2d31338:2d3152e; do
 objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
