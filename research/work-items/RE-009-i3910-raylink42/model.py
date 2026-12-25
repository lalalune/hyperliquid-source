"""Offline model and ELF utilities for RE-009 #3910, Linux node #115."""
from collections import Counter, defaultdict
from pathlib import Path
from functools import lru_cache
import json
import os
import struct
import sys

P = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("RAYLINK_REPO", P.parents[2])).resolve()
WORK = ROOT / "research/work-items"
PREFIX = "research/work-items/" + P.name
sys.dont_write_bytecode = True
sys.path.insert(0, str(WORK / "RE-009-i3910-time35"))
from clock_model import DIGEST, Image, cleared, only, require, sha, uc, word

MAP = {0x3c56090:7, 0x3c57ad0:27, 0x3c605b0:20, 0x3c69bc0:21}
BOUND = (0x3bca370, 0x3d24e80, 0x3d25f00, 0x3d26c30, 0x43037c0, 0x44e7090)
LEAF = (0x14193f0, 0x14196d0, 0x141a020)
WRITE = (0x141b1e0, 0x141b3c0, 0x141b650, 0x141b7c0, 0x141b9b0)
FORWARD = 0x3d5e820
TWO = 0x3d689f0
INDEX = 0x46a3480
SMALL = 0x22a00c0


@lru_cache(None)
def read(path):
    return json.loads(Path(path).read_bytes())


def dump(data):
    return (json.dumps(data, indent=2) + '\n').encode()


def check_file(name, data, write=False):
    path = P / name
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, 'changed ' + str(name))


SCOPE = {e['start']:e['length'] for e in read(P/'scope.json')}
require(set(SCOPE) == (set(MAP) | set(BOUND) | set(LEAF) | set(WRITE)
                       | {FORWARD, TWO, INDEX, SMALL}), 'subject set')
require(len(SCOPE) == 22 and sum(SCOPE.values()) == 15175, 'subject extent')
HOLD = tuple((a, a+n) for a,n in SCOPE.items())


def projected(data, fields):
    return cleared(data, [f['offset'] for f in fields])


def destination(raw, a, offset):
    return a + offset + 4 + word(raw, offset)


def source(row):
    item = row['source']
    n = row['end'] - row['start']
    require(item['encoding'] == 'binary' and item.get('length', n) == n, row['id'])
    offset = item.get('offset', 0)
    body = (ROOT/item['path']).read_bytes()[offset:offset+n]
    require(len(body) == n and sha(body) == item['body_sha256'], 'compiler source ' + row['id'])
    return body


def lookup(row):
    spec = row['relocations']
    val = read(ROOT/spec['path'])
    for key in spec['pointer'][:-1]:
        val = val[key]
    return val, val[spec['pointer'][-1]]


def field(f):
    return dict(offset=f['offset'], width=f.get('width',4), kind=f['kind'], addend=f['addend'])


def object_model(code, fields):
    require(all(f['kind'] in (2,4,9) and f.get('width',4)==4 for f in fields), 'field type')
    return dict(body=projected(code,fields).hex(), fields=fields)


def model_roles(a, raw_fields, record):
    # Limit the input projection to compiler roles, not the linked/observed addresses.
    tags = []
    if a in LEAF:
        tags = [e['symbol'] for e in record['edges']]
    if a in (FORWARD, INDEX):
        tags = [e['symbol'] for e in record['bindings']]
    if tags:
        require(len(tags)==len(raw_fields), 'compiler symbol count')
    aliases = {'_rjem_malloc':'malloc','Platform6detect':'detect','handle_alloc_error':'allocation',
               'raw_vec12handle_error':'handle_error','sdallocx':'sdallocx',
               'Unwind_Resume':'resume','8buffered':'buffer','memcpy':'memcpy',
               '14write_all_cold':'cold','Display3fmt':'display','hash error format':'format',
               'stdio7__eprint':'eprint','drop_in_place':'io_drop','panic_in_cleanup':'cleanup',
               '8grow_one':'grow_one','5group':'group'}
    fields = []
    for i,f in enumerate(raw_fields):
        item = field(f)
        if a in BOUND:
            role = 'field' if item['kind']==2 else ('resume' if i==len(raw_fields)-1 else 'drop')
        elif a in MAP or a in (TWO,SMALL):
            role = f.get('role','leaf')
            if role == 'leaf':
                item['leaf'] = f['leaf']
        elif a in (*LEAF,FORWARD) and item['kind']==2:
            require('anon.' in tags[i] and item['addend'] in (-4,12), 'constructor literal')
            role = 'literal0' if item['addend']==-4 else 'literal16'
        elif a==INDEX and item['kind']==2:
            require('.data.rel.ro' in tags[i], 'index descriptors')
            role = 'leaf'
            item['leaf'] = [[0,20,1],[1,8,8]][sum(t['role']=='leaf' for t in fields)]
        else:
            name = tags[i] if tags else f['role']
            role = name if name in ('malloc','sdallocx') else only(
                (v for k,v in aliases.items() if k in name), 'role '+name)
        item['role'] = role
        fields.append(item)
    return fields


def build_models():
    old = read(P/'previous.json')
    require([x['start'] for x in old] == list(SCOPE), 'registry selection')
    models = {}
    for row in old:
        a = row['start']
        require(row['end']==a+SCOPE[a] and row['component']=='abci', 'scope')
        while 'prior_candidate' in row:
            row = row['prior_candidate']
        record, fields = lookup(row)
        compiler = source(row)
        model = object_model(compiler, model_roles(a, fields, record))
        require((compiler == bytes.fromhex(model['body'])) == (a not in WRITE), 'compiler format')
        model['source'] = row['source']['path']
        if 'body' in record:
            require(bytes.fromhex(record['body']) == compiler, 'Rust object slice')
        models[hex(a)] = model
    require(sum(len(m['fields']) for m in models.values())==268, 'compiler field total')
    return models


def corpus(kind):
    # The exterior corpus draws only from emitted Rust object models.
    labels = ['RE-002-node115-elf-root-'+kind]
    if kind in ('maps','lists'):
        labels += ['RE-009-i3923-abci-root-'+kind+'-wave2-115',
                   'RE-009-node115-abci-root-thunk-visitors']
    for packet in labels:
        src = read(WORK / packet / 'records.json')
        for idx, m in enumerate(src.get('models', [])):
            if m.get('kind',kind)!=kind or 'body' not in m:
                continue
            yield packet, idx, m


def roots():
    return {int(a,16):r for a,r in read(P/'models.json').items()}


def leaf_buffer():
    folder = WORK/'RE-009-i3910-a-leaf-buffer'
    rec = read(folder/'records.json')['row']
    body = bytes.fromhex((folder/'rebuilt.hex').read_text())
    require(sha(body)==rec['source_sha256'], 'buffer compiler digest')
    return object_model(body, [dict(offset=v['offset'], kind=v['type'], addend=v['addend'])
                               for v in rec['relocations']])


if __name__ == '__main__':
    check_file('models.json', dump(build_models()), '--save' in sys.argv)
    print('Validated',len(roots()),'compiler sections, 268 original fields')
