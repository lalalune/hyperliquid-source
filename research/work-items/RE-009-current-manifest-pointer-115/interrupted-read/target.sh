set -euo pipefail
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
objdump --version | sed -n '1p'
python3 - <<'PY'
import csv, glob, hashlib, json
b = open("artifacts/node/115/hl-node", "rb").read()
fde = {int(r["start_va"],16): int(r["end_va"],16)
       for r in csv.DictReader(open("work/index/node-115-fde.tsv"), delimiter="\t")}
windows = {r["start"]:r for f in glob.glob("research/byte-windows/dep-native-*.json")
           for r in json.load(open(f))["windows"]}
for start in (0x603ae70,0x6000c60,0x6021640,0x6048e00,0x60184b0,0x6018080):
    end = fde[start]
    digest = hashlib.sha256(b[start-0x1000:end-0x1000]).hexdigest()
    assert (end,digest) == (windows[start]["end"],windows[start]["target_body_sha256"])
    print(hex(start),hex(end),digest)
PY
readelf -rW "$t" | grep -E '^00000000064d(0388|0e70) '
for a in 603ae70 6000c60 6021640 6048e00 60184b0; do
    end=$(awk -v a="0x$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
    objdump -dw -Mintel --start-address="0x$a" --stop-address="$end" "$t"
done | grep -E '^ (603(afaf|b(780|786|7a2|813|818|81d|823|833|83f|843|84f|8aa|8ac|d04))|6000e(a5|f8)|60216(73|7f|83)|604(8e77|8e7c|8ff0|8ff4|9023|9093)|6018(4(c5|e3|f.)|5([0123].|6[8c]|71|73|8a|ef|fc)|67[049])):' | sed -E 's/ <[^>]*(@@Base|@plt[+]).*//'
