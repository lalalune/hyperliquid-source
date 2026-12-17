#!/bin/bash
# From the repository root with make index fde-index outputs.
set -eo pipefail
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
python3 - <<'PY'
import csv, glob, hashlib, json
from pathlib import Path
b = Path('artifacts/node/115/hl-node').read_bytes()
for va in (0x4372e6, 0x4487dc):
    print(hex(va), b[va:b.index(b'\0', va)])
fde = {int(r['start_va'], 16): int(r['end_va'], 16)
       for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
windows = {r['start']: r for f in glob.glob('research/byte-windows/dep-native-*.json')
           for r in json.load(open(f))['windows']}
for va in (0x5d485a0, 0x5dce4c0, 0x5dd0dd0, 0x5ffe250, 0x6018080, 0x603c060,
           0x603d960, 0x61e0fe0, 0x61e2200, 0x61e5b60, 0x61e6b70):
    row = windows[va]
    src = row['source']
    end = fde[va]
    body = b[va-0x1000:end-0x1000]
    digest = hashlib.sha256(body).hexdigest()
    assert end == row['end'] and digest == row['target_body_sha256']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        assert f.read(src['length']) == body
    print(hex(va), hex(end), digest, 'raw equal')
PY
readelf -rW "$t" | grep -E '^00000000064(c(9360|9630|96d8|96f8)|d(02d8|0420)|e(e1b8|e700)) '
{
  objdump -dw -Mintel -j .plt "$t"
  for a in 5dd0dd0 61e6b70 61e5b60 61e2200 5ffe250 6018080 61e0fe0; do
    end=$(awk -v a="0x$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
    objdump -dw -Mintel --start-address="0x$a" --stop-address="$end" "$t"
  done
} | grep -E '^ (63f(1560|0ad0)|5dd(1186|1194|1198|11d1|11d3|11d6|11db|1211|1241|1ed2|1edd|1f7e|1f86|1fa6|1fa9|1fb3|1fb7|2045|204a|204f|207c|2089|2094|209c|20a4|20a7|20aa|20bc|20c7|20ca|20f3|2291|22a2|22a5|22af|22b4|2cc1|2ce5|2cf2|2cfd|2d0d|2d10|2d13|2d3c|2ed6|2ee5|2ee8|2ef1|2ef6)|61e(739f|73b1|73c1|73c5|73ed|741d|7424|7429|7437|7442|7445|7454|5b89|5b94|5c12|5d76|5d88|5d8f|5d92|6368|636f|638b|6392|639d|63a9|63be|63c7|63fb|6411|6421|648d|65b0|65b7|65b9|65d3|65e5|65f9|6603|6649|664d|6653|665a|665c|68a0|68a3|68b1|6810|682c|66ed|66f5|6722|6739|6745|6753|6806|5edf|5ee2|5ef2|64c0|64d8|64fb|6500|650e|2206|226c|227a|2286|229f|2514|2542|2555|25e7|25eb|101f|1033|12c8|12e2)|5ffe(281|286|288|28a|28f|292|296|298|29c|2a6|2ad|2b4|302|3c7|3d3)|6018(0ab|0ae|0b4|0b7|0bd|0c0|114|1c2|2d3|341)):' | sed -E 's/ <.*//'
