"""Ignored-result check wrappers of node #115 (0x54e11c0, 0x54e1260), rebuilt from src/lib.rs.

wrappers.py --write LIB.a | --register | --verify [--rebuild LIB.a]
The comparison is tools/byte_progress.compare through RE-008-alt-state-decoders/census.py.
"""
import argparse, hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C

C.HERE = HERE
WINDOWS = [(0x54e11c0, 0x54e1256, 'check_if_some_a'), (0x54e1260, 0x54e12f6, 'check_if_some_b')]
ERROR_DROP = 0x5630000


def objects(lib):
    names = subprocess.run(['ar', 't', lib], capture_output=True, text=True, check=True).stdout.split()
    out = {}
    with tempfile.TemporaryDirectory() as d:
        for n in names:
            if '.node115_ignored_check.' not in n:
                continue
            path = Path(d) / n
            path.write_bytes(subprocess.run(['ar', 'p', lib, n], capture_output=True, check=True).stdout)
            o = C.Obj(path)
            for f in o.funcs:
                out[f[0]] = f
    return out


def write(lib):
    t = C.Target()
    funcs = objects(lib)
    pool, rows = b'', []
    for a, e, sym in WINDOWS:
        f = funcs[sym]
        body, target = f[1], t.read(a, e - a)
        assert t.fde.get(a) == e and len(body) == e - a, (sym, len(body))
        rel = [{'offset': off, 'type': kind, 'addend': addend} for off, kind, s, addend in f[2]]
        r = C.byte_progress.compare(body, target, rel)
        assert r['relocation_qualified'], sym
        rows.append({'start': a, 'end': e, 'component': 'assets', 'dependency': None, 'symbol': sym,
                     'offset': len(pool), 'body_sha256': hashlib.sha256(body).hexdigest(),
                     'target_body_sha256': hashlib.sha256(target).hexdigest(),
                     'raw_equal_bytes': r['raw_equal_bytes'], 'relocations': rel})
        pool += body
        print(hex(a), sym, len(body), 'raw-equal', r['raw_equal_bytes'], 'relocations', [(x['offset'], x['type']) for x in rel])
    (HERE / 'bodies.bin').write_bytes(pool)
    doc = {'crate': 'node115_ignored_check', 'windows_total': len(rows), 'bytes_total': sum(w['end'] - w['start'] for w in rows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in rows), 'windows': rows}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))


def verify(lib=None):
    doc = C.verify()
    t = C.Target()
    for w in doc['windows']:
        a = w['start']
        drop = a + 0x89 + 5 + struct.unpack('<i', t.read(a + 0x8a, 4))[0]
        assert drop == ERROR_DROP, hex(drop)
    if lib:
        funcs = objects(lib)
        pool = (HERE / 'bodies.bin').read_bytes()
        for w in doc['windows']:
            assert funcs[w['symbol']][1] == pool[w['offset']:w['offset'] + w['end'] - w['start']], w['symbol']
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')
    return doc


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='LIB')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='LIB')
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        C.register()
    if a.verify:
        verify(a.rebuild)
