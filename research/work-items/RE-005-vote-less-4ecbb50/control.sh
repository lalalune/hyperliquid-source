#!/usr/bin/env bash
# Run from the repository root with a fresh path under work/.
set -euo pipefail
out=${1:?new directory}
d=$(dirname "$0")
[[ $out == work/* && ! -e $out ]]
mkdir -p "$out"
sed 's/a.cmp(b) == std::cmp::Ordering::Less/a.cmp(b).is_lt()/' "$d/less.patch" >"$out/less.patch"
cp "$d/build.sh" "$out/build.sh"
bash "$out/build.sh" "$out/control"
PYTHONPATH="$d" python3 -B - "$out/control" <<'PY'
from census import HERE, Path, V, G, json, require, sys
target = V.insert.Target()
print('Node 115', V.insert.SHA)
doc = json.loads((HERE/'census.json').read_bytes())
obj = doc['compiler']
code, fields, _ = V.describe(V.functions(Path(sys.argv[1]).resolve())[obj['symbol']])
require((len(code), len(fields)) == (3356, 40), 'control shape')
for row in doc['records']:
    a = row['start']
    try:
        V.compare(target, a, code, fields, b'')
    except ValueError as e:
        print('is_lt control', len(code), 'vs', len(target.body(a)), str(e))
    else:
        raise ValueError('accepted is_lt control')
tree, = [v for n, v in obj['helpers'].items() if 'btree3map' in n]
_, calls = G.check_child(target, 0x4d3dcd0, tree)
require(len(calls) == 3 and {r['destination'] for r in calls} == {'0x513b420'}, 'iterator')
print('0x4d3dcd0', len(target.body(0x4d3dcd0)), 'tree comparison matches outside', calls)
PY
