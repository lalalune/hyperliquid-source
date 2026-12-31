#!/usr/bin/env python3
"""Static #115 proof; run from repository root with no arguments. MIT."""
import copy
import importlib.util
import json
from hashlib import sha256
from pathlib import Path
import struct
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from elf_index import sections
from fde_extents import fde_extents

NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STRICT = 'research/work-items/RE-001-node115-exact-copy-registration/strict.json'
PINS = json.loads((HERE / 'focused.json').read_bytes())
node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert sha256(node).hexdigest() == NODE == PINS['target_sha256']
text, = [s for s in sections(node) if s['name'] == '.text']
frames = {f['start']: f for f in fde_extents(node)[1] if f['section'] == '.text'}
db = load_registry(ROOT)
records = json.loads((ROOT / STRICT).read_bytes())['records']

def check(rows, windows, binary):
    for expected in PINS['records']:
        a = expected['start']
        matches = [(i, r) for i, r in enumerate(rows) if r['start'] == a]
        assert len(matches) == 1, 'unique record'
        i, r = matches[0]
        assert r == expected, 'focused record identity'
        owners = [w for w in windows if w['target'] == 'node115'
                  and w['start'] < r['end'] and a < w['end']]
        assert len(owners) == 1, 'unique non-overlapping owner'
        w, = owners
        assert (w['start'], w['end'], w['component'], w['dependency']) == (a, r['end'], 'foundation', 'rust-core')
        assert w['id'] == f'node115-xcopy-{a:x}' and w['evidence'] == STRICT
        assert w['relocations'] == dict(path=STRICT, pointer=['records', i, 'relocations'])
        assert w['source'] == r['source']
        assert w['target_body_sha256'] == r['target_body_sha256']
        fde = {0x5bd0470:0x13c7f30, 0x4529a30:0xeccddc}[a]
        assert (frames[a]['end'], frames[a]['fde']) == (r['end'], fde)
        pos = a - text['address'] + text['offset']
        body = bytearray(binary[pos:pos+r['bytes']])
        assert sha256(body).hexdigest() == r['target_body_sha256']
        source = r['source']
        raw = (ROOT / source['path']).read_bytes()[source['offset']:source['offset']+source['length']]
        assert sha256(raw).hexdigest() == source['body_sha256']
        donor = r['twin_start']
        assert donor == {0x5bd0470:0x143a860, 0x4529a30:0x2a8d4f0}[a]
        assert frames[donor]['end'] - donor == len(raw)
        dp = donor - text['address'] + text['offset']
        donor_body = bytearray(binary[dp:dp+len(raw)])
        used = set()
        for field, refs in zip(r['relocations'], r['referents'], strict=True):
            off = field['offset']
            assert field['width'] == 4 and 0 <= off <= len(raw)-4
            assert not used.intersection(range(off,off+4))
            used.update(range(off,off+4))
            kind = 'c' if field['kind'] == 4 else 'd'
            old = donor + off - field['addend'] + struct.unpack_from('<i',donor_body,off)[0]
            dest = a + off - field['addend'] + struct.unpack_from('<i',body,off)[0]
            assert refs == [off,kind,old,dest]
            body[off:off+4] = donor_body[off:off+4] = bytes(4)
        assert bytes(body) == bytes(donor_body) == raw
        print(f'PASS {a:#x}: {len(raw)} bytes, {len(used)} relocation bytes, donor {donor:#x}', flush=True)

check(records, db['windows'], node)

def reject(label, rows=None, windows=None, binary=None):
    try:
        check(records if rows is None else rows, db['windows'] if windows is None else windows,
              node if binary is None else binary)
    except (AssertionError, KeyError):
        print('REJECT', label, flush=True)
    else:
        raise AssertionError('mutation accepted: '+label)

a = PINS['records'][0]['start']
i = next(i for i,r in enumerate(records) if r['start'] == a)
reject('missing record', rows=[r for r in records if r['start'] != a])
reject('duplicate record', rows=records+[records[i]])
for key,value in [('twin_start',0),('target_body_sha256','0'*64),('end',records[i]['end']+1)]:
    rows=copy.deepcopy(records); rows[i][key]=value
    reject(key,rows=rows)
rows=copy.deepcopy(records); rows[i]['referents'][0][-1]+=8
reject('referent',rows=rows)
own=next(w for w in db['windows'] if w['target']=='node115' and w['start']==a)
reject('overlapping owner',windows=db['windows']+[own])
for key,value in [('component','consensus'),('relocations',dict(path=STRICT,pointer=['records',108,'relocations']))]:
    windows=copy.deepcopy(db['windows'])
    next(w for w in windows if w['target']=='node115' and w['start']==a)[key]=value
    reject(key,windows=windows)
for offset in (0,records[i]['relocations'][0]['offset']):
    changed=bytearray(node); changed[a-text['address']+text['offset']+offset]^=1
    reject('target byte '+str(offset),binary=changed)

# Exercise the actual repaired regression, including its historical partition.
spec=importlib.util.spec_from_file_location('peer_test', ROOT/'tests/test_collections_peer_relocations_115.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.CollectionReferences().test_reconstruct_from_disjoint_functions()
print('PASS complete historical peer regression', flush=True)
# Ensure its new ownership check, not only this proof, rejects overlap.
mutated=dict(db,windows=db['windows']+[own])
with patch.object(m,'load_registry',return_value=mutated):
    try:
        m.CollectionReferences().test_reconstruct_from_disjoint_functions()
    except AssertionError:
        print('REJECT actual regression overlapping owner', flush=True)
    else:
        raise AssertionError('actual regression accepted overlap')
print('PASS static proof and 12 mutation controls; no captured executable run', flush=True)
