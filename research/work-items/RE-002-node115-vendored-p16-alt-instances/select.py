#!/usr/bin/env python3
"""Census of the harness against the functions of part 16 of the vendored-crates list.

The comparison, the operand check and the attribution are those of census.py, a copy of
RE-010-alt-trading-state-json-decoders/census.py. Only addresses in functions.txt are selected.

select.py --write OBJDIR      select windows, write bodies.bin and census.json
select.py --register          write the shard and pin the evidence digests
select.py --verify [--rebuild OBJDIR]
"""
import argparse, hashlib, importlib.util, json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
spec = importlib.util.spec_from_file_location(
    'census', HERE / 'census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
WANTED = {int(x, 16) for x in (HERE / 'functions.txt').read_text().split()}
_candidates = census.candidates


def candidates(t, objdir, crate):
    return {a: v for a, v in _candidates(t, objdir, crate).items() if a in WANTED}


census.candidates = candidates


def register():
    """The register step of census.py, which keeps the order of the shard list."""
    plan, doc = json.loads((HERE / 'plan.json').read_text()), json.loads((HERE / 'census.json').read_text())
    rel = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, w in enumerate(doc['windows']):
        row = {'id': f"{plan['prefix']}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x})",
               'component': w['component']}
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update(target='node115', start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                   source={'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'],
                           'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
                   source_kind='published-crate rebuild' if w['dependency'] else 'first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
                   evidence=rel + '/census.json',
                   relocations={'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']})
        rows.append(row)
    dump = lambda p, v: p.write_text(json.dumps(v, separators=(',', ':')) + '\n', encoding='utf-8')
    dump(ROOT / plan['shard'], {'schema_version': 1, 'windows': rows})
    index_path = ROOT / 'research/byte-windows.json'
    index = json.loads(index_path.read_text())
    if plan['shard'] not in index['shards']:
        index['shards'].append(plan['shard'])
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index_path.write_text(json.dumps(index, separators=(',', ':'), ensure_ascii=False) + '\n')
    print('registered', plan['shard'], len(rows), 'windows', sum(w['end'] - w['start'] for w in doc['windows']), 'bytes')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        census.write(a.write)
    if a.register:
        register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
