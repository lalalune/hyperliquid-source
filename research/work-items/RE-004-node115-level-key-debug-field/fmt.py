"""<&NonZero<i64> as Debug>::fmt of node #115 (0x25ead20, 0x50d8ba0), rebuilt from src/main.rs.

fmt.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
OBJDIR is the release deps directory of a RUSTFLAGS=-Csave-temps build (see README Replay).
The comparison is tools/byte_progress.compare through RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C

C.HERE = HERE
CRATE = 'level_key_debug'
TARGETS = [(0x25ead20, 0x241e7a0), (0x50d8ba0, 0x51ad1c0)]
LABEL = 'core (rustc-1.95.0-sysroot) <&NonZero<i64> as Debug>::fmt, field of orderbook LevelKey'


def functions(objdir):
    out = []
    for p in sorted(glob.glob(f'{objdir}/{CRATE}-*.{CRATE}.*-cgu.*.rcgu.o')):
        o = C.Obj(p)
        out += [(o, f) for f in o.funcs if 'Debug' in f[0]]
    return out


def calls(t, a):
    code = t.read(a, t.fde[a] - a)
    out = []
    for i in range(len(code) - 4):
        if code[i] == 0xe8:
            d = a + i + 5 + struct.unpack('<i', code[i + 1:i + 5])[0]
            if d in t.fde:
                out.append(d)
    return out


def write(objdir):
    t = C.Target()
    funcs = functions(objdir)
    pool, rows = b'', []
    for a, caller in TARGETS:
        e = t.fde[a]
        target = t.read(a, e - a)
        hits = []
        for o, f in funcs:
            rel = [{'offset': off, 'type': k, 'addend': ad} for off, k, s, ad in f[2]]
            if len(f[1]) == e - a and C.byte_progress.compare(f[1], target, rel)['relocation_qualified']:
                hits.append((o, f, rel))
        (o, f, rel), = hits
        counts, bad, text = C.operand_check(t, o, f, a)
        assert not bad, (hex(a), bad)
        assert calls(t, caller).count(a) == 2, hex(caller)
        names = [s.name for off, k, s, ad in f[2] if k in C.GOT]
        lea = [off for off, k, s, ad in f[2] if k not in C.GOT]
        data = [t.read(a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0], n) for off, n in zip(lea, (16, 16, 2), strict=True)]
        assert data == [b'0123456789abcdef', b'0123456789ABCDEF', b'0x'], data
        r = C.byte_progress.compare(f[1], target, rel)
        if not pool:
            pool = f[1]
        assert pool == f[1]
        rows.append({'start': a, 'end': e, 'component': 'foundation', 'dependency': 'rust-core',
                     'symbol': LABEL, 'mangled': f[0], 'caller': hex(caller), 'offset': 0,
                     'body_sha256': hashlib.sha256(f[1]).hexdigest(),
                     'target_body_sha256': hashlib.sha256(target).hexdigest(),
                     'raw_equal_bytes': r['raw_equal_bytes'], 'relocations': rel, 'got_symbols': names,
                     'data': [x.decode() for x in data]})
        print(hex(a), e - a, 'raw-equal', r['raw_equal_bytes'], 'operands', dict(sorted(counts.items())),
              'data', [x.decode() for x in data], 'caller', hex(caller))
        print('  GOT', names)
    (HERE / 'bodies.bin').write_bytes(pool)
    doc = {'crate': CRATE, 'windows_total': len(rows), 'bytes_total': sum(w['end'] - w['start'] for w in rows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in rows), 'windows': rows}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1) + chr(10))
    print('windows', doc['windows_total'], 'bytes', doc['bytes_total'], 'raw-equal', doc['raw_equal_bytes'])


def verify(objdir=None):
    doc = C.verify()
    if objdir:
        funcs = {f[0]: f[1] for _, f in functions(objdir)}
        pool = (HERE / 'bodies.bin').read_bytes()
        for w in doc['windows']:
            assert funcs[w['mangled']] == pool[w['offset']:w['offset'] + w['end'] - w['start']], hex(w['start'])
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')
    return doc


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIR')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', metavar='OBJDIR')
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        C.register()
    if a.verify:
        verify(a.rebuild)
