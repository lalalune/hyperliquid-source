set -eu
p=research/work-items/RE-006-point-json-2d1f140
mkdir -p work/i83
sed '/black_box(<Map as SerializeMap>/d;s@work/i83/point/harness@work/i83/control/harness@g' "$p/build.sh" >work/i83/no-roots.sh
bash work/i83/no-roots.sh negative
python3 -B - "$p" <<'PY'
from pathlib import Path
import json
import sys
sys.path.insert(0, 'research/work-items/RE-008-alt-state-decoders')
import census

packet = Path(sys.argv[1])
targets = json.loads((packet/'records.json').read_text())['records'][0]['fields']
rows = []
root = Path('work/i83/point-negative/release')
stem, = [p.name for p in (root/'deps').glob('hyp-*') if p.samefile(root/'hyp')]
for path in sorted((root/'deps').glob(stem+'.hyp.*rcgu.o')):
    rows.extend(f for f in census.Obj(path).funcs if '..Point$GT$9serialize' in f[0])
fn, = rows
assert fn[1] == (packet/'raw.bin').read_bytes()
for (i,k,s,add),r in zip(fn[2],targets,strict=True):
    assert (i,k,add,s.name) == (r['offset'],r['kind'],r['addend'],r['symbol'])
print('no explicit entry roots: identical Point body and 14 RELAs')
PY
