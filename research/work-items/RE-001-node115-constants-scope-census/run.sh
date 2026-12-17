set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-constants-scope-census
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git rev-parse HEAD
run python3 -B $P/census.py
run python3 -B $P/scope.py
run python3 -B -c "import json; d=json.load(open('$P/census.json')); [print(r['start'], r['end'], r['bytes'], r['registered'], r['components'], r['anchors']) for r in d['rows'] if any(not a.startswith('static-config') for a in r['anchors'])]"
run python3 -B $P/owners.py
run python3 -B -m pytest -q tests/test_constants_scope_census_115.py
run python3 -B -c "import importlib.util, collections; s=importlib.util.spec_from_file_location('c', '$P/census.py'); c=importlib.util.module_from_spec(s); s.loader.exec_module(c); reg=c.registry(); [print('data', a, hex(lo), sz, [w['id'] for w in reg if w['start'] < lo+sz and w['end'] > lo]) for a, lo, sz in [('awsname-f64', 0x4671d0, 632), ('awsname-names-a', 0x63f8788, 1264), ('awsname-names-b', 0x6410ce8, 1264), ('global_constants-locations', 0x64111d8, 0x78)]]; print('constants windows by source_kind', dict(collections.Counter(w.get('source_kind') for w in reg if w['component'] == 'constants')))"
run python3 -B -c "import json, sys, collections; sys.path.insert(0, 'tools'); from elf_index import sections; d=open('artifacts/node/115/hl-node', 'rb').read(); secs=[s for s in sections(d) if s['address']]; top=json.load(open('research/byte-windows.json')); ws=list(top.get('windows', [])); [ws.extend(json.load(open(p))['windows']) for p in top.get('shards', [])]; c=collections.Counter(next((x['name'] for x in secs if x['address'] <= w['start'] < x['address'] + x['size']), '?') for w in ws if w.get('target') == 'node115'); print('live registry node115 windows by section', dict(c))"
