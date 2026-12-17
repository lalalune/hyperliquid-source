# Run from the repository root after make fde-index. Only Python models run.
set -euo pipefail
p=research/work-items/RE-001-histogram-stats-family-115
b=artifacts/node/115/hl-node
echo "RE-001 #3906 Linux x86-64 #115"
pin="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b"
echo "$pin"
echo "$pin" | sha256sum -c -
python3 -V
objdump --version | sed -n '1p'
grep -E '^0x(5eeb2e0|606b080|606b1d0|606bdf0|606be40|606bf10|6070500|60716d0|6071a00)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E ' (606be40|606af40|606bdf0|606b1d0|606c140|5eeb2e0)$'
dump() { objdump -d --start-address=0x"$1" --stop-address=0x"$2" "$b"; }
while read -r name start end; do
    diff <(tail -n +3 "$p/$name.txt") <(dump "$start" "$end" | tail -n +3)
    echo "$name $start..$end OK"
done <<'RANGES'
boundaries_static_init 606c140 606c16b
boundaries_init 606bf10 606c134
bucket_count_init 606b080 606b0a2
shared_init 606b020 606b07c
locked_init 606b0c0 606b10a
merge_inner 606b1d0 606b253
merge_wrapper 606bdf0 606be3d
merge_entry 606be40 606bed5
name_accessor 606af40 606af4c
RANGES
dump 5eeb2e0 5eeb2e9 | grep '^ '
dump 6071a00 6071a8a | grep -E '6071a(14|81|85):'
dump 60716d0 60717fa | grep -E '60717(19|7a|82|89|90|93|a0|a3|a7|cc|d1|d8|dc|de|f7):'
dump 6070500 60705ae | grep -E '60705(0b|12|20|2f|3b|60|65|6f|71|77|83|8a|8d|90|95|9a|9f|a2|a6|a9|ac):'
python3 -IB - "$b" <<'PY'
import struct, sys
data = open(sys.argv[1], 'rb').read()
assert data[0x43fa67:0x43fa75] == b'HistogramImpl\0'
seeds = struct.unpack_from('<QQ', data, 0x453950)
x, factor, limit = [struct.unpack_from('<d', data, a)[0]
                    for a in (0x459608, 0x4596c8, 0x459090)]
print(seeds, x, factor, limit.hex())
assert seeds == (1, 2) and x == seeds[1]*factor == 3 and limit == 2**64
n = len(seeds)
while x <= limit:
    last = x
    n += 1
    x *= factor
print('count', n, 'last/next unrounded', last.hex(), x.hex(),
      'first/last/end', *(hex(0x28 + 8*i) for i in (0, n-1, n)))
assert n == 109 and 0x28 + 8*n == 0x390
PY
w=$(mktemp -d work/merge3906.XXXXXX)
trap 'rm -rf "$w"' EXIT
for v in main review; do
    if [[ $v == main ]]; then
        rev=6bda0c3c6e9026640fc44e277d70b5539eefa01e
    else
        rev=b36343465c3f6b158f4395cc74162c2d088806ca
    fi
    echo "$v $rev"
    mkdir -p "$w/$v"/{tools,tests}
    for path in tools/histogram_stats_115.py tests/test_histogram_stats_115.py; do
        git show "$rev:$path" > "$w/$v/$path"
        git hash-object "$w/$v/$path"
    done
    python3 -IB "$w/$v/tests/test_histogram_stats_115.py"
    python3 -IB "$p/merge-proof/retry.py" "$w/$v/tools" "$v"
done
echo 'Review suite against main model'
cp "$w/review/tests/test_histogram_stats_115.py" "$w/main/tests/"
rc=0
python3 -IB "$w/main/tests/test_histogram_stats_115.py" 2>&1 | sed "s|$PWD/$w/||g" > "$w/negative" || rc=$?
cat "$w/negative"
grep -qx "IndexError: list index out of range" "$w/negative"
echo "exit $rc"
test "$rc" = 1
