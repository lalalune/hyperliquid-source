#!/usr/bin/env python3
"""Replace seven existing comparisons; never add a window or change a gate."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREFIX = HERE.relative_to(ROOT).as_posix()
records = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
rows = {r['start']: (i, r) for i, r in enumerate(records['windows'])}
path = ROOT / 'research/byte-windows/fp-risk.json'
registry = json.loads(path.read_text(encoding="utf-8"))
seen = set()
for w in registry['windows']:
    if w['start'] not in rows:
        continue
    i, r = rows[w['start']]
    assert w['component'] == 'risk' and w['target'] == 'node115'
    assert w['end'] == r['end'] and w['target_body_sha256'] == r['target_body_sha256']
    assert w['start'] not in seen and not w.get('dependency')
    seen.add(w['start'])
    if w['evidence'] != PREFIX + '/records.json':
        w['prior_candidate'] = {k: w[k] for k in ('source', 'evidence', 'relocations', 'boundary_basis')}
    w['source'] = dict(path=PREFIX+'/body.bin', encoding='binary', offset=0, length=25,
                       body_sha256=r['source_sha256'])
    w['evidence'] = PREFIX + '/records.json'
    w['relocations'] = dict(path=PREFIX+'/records.json', pointer=['windows', i, 'relocations'])
    w['boundary_basis'] = ('Complete Node #115 .eh_frame FDE; independently authored Rust 1.95.0 ThinLTO '
                           'diagnostic formatter, two clean offline locked builds; exact .rodata literal, '
                           'visitor vtable and decoder use site checked; compiler operand remains unplaced')
assert seen == set(rows)
path.write_text(json.dumps(registry, separators=(',', ':'))+'\n', encoding="utf-8")
index_path = ROOT / 'research/byte-windows.json'
index = json.loads(index_path.read_text(encoding="utf-8"))
for filename in ('records.json', 'body.bin'):
    index['evidence_sha256'][PREFIX + '/' + filename] = hashlib.sha256((HERE / filename).read_bytes()).hexdigest()
index_path.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False)+'\n', encoding="utf-8")
print('Replaced 7 existing comparisons; 0 new windows, 0 changed gates')
