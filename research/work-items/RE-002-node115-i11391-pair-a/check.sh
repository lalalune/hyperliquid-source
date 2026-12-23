set -eu
export LC_ALL=C
p=research/work-items/RE-002-node115-i11391-pair-a
w=work/i11391-pair-a
mkdir -p "$w"
printf 'RE-002 #11391 node #115 Snappy source comparison\n'
git rev-parse HEAD
uname -sm
python3 -V
g++ --version | head -1
readelf --version | head -1
sha256sum artifacts/node/115/hl-node
for i in 1 2; do
  echo "python3 -B $p/verify.py > $w/run$i.json"
  python3 -B "$p/verify.py" > "$w/run$i.json"
  cmp "$p/records.json" "$w/run$i.json"
  cmp "$p/candidate.bin" "$w/candidate.bin"
  echo "cmp records.json + candidate.bin PASS"
  sha256sum "$w/run$i.json" "$w/candidate.bin"
done
cmp "$w/run1.json" "$w/run2.json"
echo "independent build outputs identical"
python3 -B - "$p/records.json" <<'PY'
import sys,json
r=json.load(open(sys.argv[1]))
for case,b in r["builds"].items():
 print(f"{case:20s} raw {b['equal_frames']:2}/13 {b['equal_bytes']:3}/280  differing relocation slots {len(b['different_slots']):2}  {b['delete'][0]}")
print("Rejected controls",r['rejected'])
print("PASS")
PY
python3 -B - <<'PY'
import mmap, re
with open('research/catalogue/data-coverage.json','rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
    intervals = [(0x64d9dc8,0x64d9e90),(0x12e3b8,0x12e580),(0x980c00,0x980c82)]
    count = [0]*len(intervals)
    for hit in re.finditer(rb'"start":(\d+),"end":(\d+)', m):
        a,b = map(int,hit.groups())
        for i,(lo,hi) in enumerate(intervals):
            count[i] += a < hi and lo < b
    assert count[2] >= 1
    print("Current catalogue overlaps (relro, relative, names)", count)
PY
