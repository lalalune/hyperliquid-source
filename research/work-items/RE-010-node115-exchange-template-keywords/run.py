#!/usr/bin/env python3
"""Compare the outcome-template keyword check of node 115 (0x4492f10) with a rustc 1.95.0 ThinLTO rebuild.

run.py --build OUT      build harness/ into OUT (save-temps, CARGO_INCREMENTAL=0, 3 codegen units from Cargo.toml)
run.py --write OUT      extract Template::check_keywords from the post-ThinLTO objects, write object.bin and records.json
run.py --register       add the window to research/byte-windows/exchange-template-keywords.json
run.py --verify         recheck object.bin and records.json against the authenticated capture
"""
import argparse
import glob
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('template_keywords_census', HERE.parent / 'RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
byte_progress = census.byte_progress

START = 0x4492F10
SYMBOL = '_ZN3app4tmpl8Template14check_keywords'
REL = HERE.relative_to(ROOT).as_posix()
SHARD = 'research/byte-windows/exchange-template-keywords.json'
ID = 'node115-exchange-template-keywords-4492f10'
LABEL = ('exchange outcome template check: every keyword of an L1Map<String, _> must appear as {keyword} in the question, '
         'description or optional parent texts, else Err("unused template keyword"); unmatched same-extent candidate '
         '(same length, two instructions scheduled differently) (0x4492f10)')


def build(out):
    env = dict(os.environ, CARGO_TARGET_DIR=str(Path(out).resolve()), CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '-p', 'app', '--release', '--locked'], cwd=HERE / 'harness', env=env, check=True)


def find(out):
    hits = []
    for p in sorted(glob.glob(f'{out}/release/deps/app-*.app.*-cgu.*.rcgu.o')):
        for fn in census.Obj(p).funcs:
            if fn[0].startswith(SYMBOL):
                hits.append(fn)
    bodies = {fn[1] for fn in hits}
    assert len(bodies) == 1, f'{len(hits)} instances, {len(bodies)} bodies'
    return hits[0]


def destinations(t, start, rels):
    """Where each relocated field of the target body leads (GOT slots resolved through .rela.dyn)."""
    out = []
    for r in rels:
        field = struct.unpack('<i', t.read(start + r['offset'], 4))[0]
        dest = start + r['offset'] + 4 + field
        if r['type'] in census.GOT:
            dest = t.rel.get(dest - 4 - r['addend'], dest)
        out.append(hex(dest))
    return out


def result(t, body, rels):
    end = t.fde[START]
    target = t.read(START, end - START)
    masked = {r['offset'] + i for r in rels for i in range(4)}
    same = len(body) == len(target)
    unequal = [i for i in range(len(target)) if i not in masked and (not same or body[i] != target[i])]
    cmp = byte_progress.compare(body, target, rels) if same else None
    return dict(start=START, end=end, size=end - START, built_size=len(body),
                target_body_sha256=hashlib.sha256(target).hexdigest(), source_body_sha256=hashlib.sha256(body).hexdigest(),
                relocation_qualified=bool(cmp and cmp['relocation_qualified']),
                raw_equal_bytes=cmp['raw_equal_bytes'] if cmp else None,
                unmasked_unequal_offsets=unequal, relocations_count=len(rels),
                target_destinations=destinations(t, START, rels))


def write(out):
    t = census.Target()
    fn = find(out)
    rels = census.rows_for(fn)
    (HERE / 'object.bin').write_bytes(fn[1])
    doc = dict(target_sha256=census.SHA, symbol=fn[0], relocations=rels, **result(t, fn[1], rels))
    (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    summary(doc)


def summary(doc):
    print('size', doc['size'], 'built', doc['built_size'], 'relocations', doc['relocations_count'],
          'raw_equal', doc['raw_equal_bytes'], 'qualified', doc['relocation_qualified'],
          'unmasked_unequal', len(doc['unmasked_unequal_offsets']), doc['unmasked_unequal_offsets'])


def verify():
    t = census.Target()
    doc = json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    body = (HERE / 'object.bin').read_bytes()
    assert doc['target_sha256'] == census.SHA
    fresh = result(t, body, doc['relocations'])
    for k, v in fresh.items():
        assert doc[k] == v, k
    summary(doc)
    return doc


def register():
    doc = verify()
    row = dict(id=ID, component='exchange', target='node115', label=LABEL, start=START, end=doc['end'],
               target_body_sha256=doc['target_body_sha256'],
               source=dict(path=REL + '/object.bin', encoding='binary', offset=0, length=doc['size'],
                           body_sha256=doc['source_body_sha256']),
               source_kind='Rust 1.95.0 ThinLTO object before placement',
               boundary_basis='Complete 115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
               evidence=REL + '/records.json',
               relocations=dict(path=REL + '/records.json', pointer=['relocations']))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[row]), indent=2) + '\n', encoding="utf-8")
    index_path = ROOT / 'research/byte-windows.json'
    raw = index_path.read_text(encoding="utf-8")
    index = json.loads(raw)
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('object.bin', 'records.json'):
        index['evidence_sha256'][f'{REL}/{name}'] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    if raw.startswith('{\n'):
        index_path.write_text(json.dumps(index, indent=2) + '\n', encoding="utf-8")
    else:
        index_path.write_text(json.dumps(index, separators=(',', ':')) + '\n', encoding="utf-8")
    print('registered', ID)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--build')
    p.add_argument('--write')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    a = p.parse_args()
    if a.build:
        build(a.build)
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify:
        verify()
