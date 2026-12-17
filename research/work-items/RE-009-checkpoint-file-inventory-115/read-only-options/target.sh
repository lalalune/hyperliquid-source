#!/bin/bash
# RE-009 #3910, from the repository root after make index fde-index.
set -eo pipefail
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
python3 - <<'PY'
import csv, glob, hashlib, json
from pathlib import Path
b = Path('artifacts/node/115/hl-node').read_bytes()
for a in (0x43732b, 0x44df9e, 0x4453c5):
    print(hex(a), b[a:b.index(b'\0', a)])
ends = {int(r['start_va'], 16): int(r['end_va'], 16)
        for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
windows = {r['start']: r for f in glob.glob('research/byte-windows/dep-native-*.json')
           for r in json.load(open(f))['windows']}
for a in (0x5dd0dd0, 0x5e57ae0, 0x5e6bb10, 0x5e6eda0, 0x5e724b0, 0x5fd9cb0,
          0x603e810, 0x603e9c0, 0x603f190, 0x603f980, 0x6042ac0, 0x61d0df0):
    row = windows[a]
    src = row['source']
    body = b[a-0x1000:ends[a]-0x1000]
    digest = hashlib.sha256(body).hexdigest()
    assert ends[a] == row['end'] and digest == row['target_body_sha256']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        assert src['body_sha256'] == digest and f.read(len(body)) == body
    print(hex(a), hex(ends[a]), digest, 'raw equal')
PY
readelf -rW "$t" | grep -E '^00000000064c(b398|b450|b588|ea10|eb38) '
{
  for a in 5dd0dd0 5e6bb10 5e6eda0 5e724b0 603e810 603e9c0 603f190 603f980 6042ac0 61d0df0; do
    end=$(awk -v a="0x$a" '$1==a {print $2}' work/index/node-115-fde.tsv)
    objdump -dw -Mintel --start-address="0x$a" --stop-address="$end" "$t"
  done
} | grep -E '^ (5dd(1ad5|1ae7|1af3|1afa|1df8|1dfb|2792|2798|2854|2859|2860|2867)|5e6(bb3c|c8db|c8ef|d643|d64a|d805|d808|d827|d82a|d845|d873|d878|d87a|d87c|d883|d885|d88c|d893|d896|d89a|d8ba|d8bc|d8c0|d8c7|d8ce|d8d9|d8dc|d8f6|d900|d906|d916|d922|d92f|d932|d93c|d95e|d965|d970|d977|d97e|db5a|db69|db74|edc7|ede4|ede8)|5e726(3f|79|84|8a|90)|603(e820|e84a|e868|e9f8|f369|f386|f3ac|f450|f466|f470|f472|f47d|f481|f485|f487|f48a|f48d|f494|f4a8|f5b0|f7b3|f7ba|f7c5|f7cb|f9b6)|6042b(26|2d|37|4a|51|5b)|61d0e(0c|27|2a|31|34|5d|61|63|66|69|70)):' | sed -E 's/ <.*//'
