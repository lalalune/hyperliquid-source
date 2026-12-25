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
head -4 "$w/rows"
for i in 1 2; do
 rustc --edition=2024 --crate-name spot --crate-type lib -O "$c/src/lib.rs" -o "$w/libspot.rlib"
 rustc --edition=2024 -O "$q/check.rs" --extern spot="$w/libspot.rlib" -o "$w/check"
 "$w/check" < "$w/rows" > "$w/$i"
done
cmp "$w/1" "$w/2"
cat "$w/1"
for field in 128 172 converter; do
 python3 - "$w/rows" "$field" > "$w/bad" <<'PY'
import sys
rows = open(sys.argv[1]).readlines()
r = rows[0].split()
if sys.argv[2] == "converter":
    r[5] = "2"
else:
    k = 2*int(sys.argv[2])
    r[-1] = r[-1][:k] + ("%x" % (1 ^ int(r[-1][k],16))) + r[-1][k+1:]
rows[0] = " ".join(r) + "\n"
print("".join(rows),end="")
PY
 if "$w/check" < "$w/bad" > "$w/err" 2>&1; then exit 1; fi
 grep -E "record byte $field|failed: $field" "$w/err"
done
for range in 2d31430:2d3145a 2d32af0:2d32dde; do
 objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
