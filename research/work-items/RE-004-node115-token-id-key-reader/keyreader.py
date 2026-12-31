"""TokenId JSON map-key reader of node #115 (0x2925850), from the RE-001-foundation-spot-token-json build.

keyreader.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
OBJDIR is an output directory of RE-001-foundation-spot-token-json/build.sh (see README Replay).
The comparison is tools/byte_progress.compare through RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C

C.HERE = HERE
START, CALLER, CHECK_LEN = 0x2925850, 0x27abfe0, 0x26fa2a0
LABEL = 'serde_json MapKey<StrRead> deserialize of TokenId (H128 hex newtype), key reader of the token_id_to_token JSON map'


def function(objdir):
    hits = []
    for p in sorted(glob.glob(f'{objdir}/map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o')):
        o = C.Obj(p)
        hits += [(o, f) for f in o.funcs if '7TokenId' in f[0] and '6MapKey' in f[0] and '11deserialize' in f[0]]
    (hit,) = hits
    return hit


def location(t, o, f):
    off, kind, sym, addend = [r for r in f[2] if r[1] == 2][0]
    i, so, _ = o.referent(sym, addend + 4)
    ours = o.bytes(i)[so:so + 24]
    dest = START + off + 4 + struct.unpack('<i', t.read(START + off, 4))[0]
    theirs = t.read(dest, 24)
    path = t.read(t.rel[dest], struct.unpack('<Q', theirs[8:16])[0])
    return {'offset': off, 'target': hex(dest), 'target_path': path.decode(), 'target_line_col': list(struct.unpack('<II', theirs[16:24])),
            'build_len': struct.unpack('<Q', ours[8:16])[0], 'build_line_col': list(struct.unpack('<II', ours[16:24]))}


def write(objdir):
    t = C.Target()
    o, f = function(objdir)
    e = t.fde[START]
    target = t.read(START, e - START)
    rel = [{'offset': off, 'type': k, 'addend': ad} for off, k, s, ad in f[2]]
    r = C.byte_progress.compare(f[1], target, rel)
    assert len(f[1]) == e - START and r['relocation_qualified']
    counts, bad, _ = C.operand_check(t, o, f, START)
    assert not bad, bad
    code = t.read(CALLER, t.fde[CALLER] - CALLER)
    sites = [CALLER + i for i in range(len(code) - 4) if code[i] == 0xe8 and CALLER + i + 5 + struct.unpack('<i', code[i + 1:i + 5])[0] == START]
    assert sites == [0x27ac081], sites
    calls = {s.name: hex(START + off + 4 + struct.unpack('<i', t.read(START + off, 4))[0]) for off, k, s, ad in f[2] if k == 4}
    assert list(calls.values()) == [hex(CHECK_LEN)], calls
    loc = location(t, o, f)
    row = {'start': START, 'end': e, 'component': 'foundation', 'dependency': 'vendored-crates', 'symbol': LABEL,
           'mangled': f[0], 'offset': 0, 'caller_site': hex(sites[0]), 'direct_calls': calls, 'panic_location': loc,
           'body_sha256': hashlib.sha256(f[1]).hexdigest(), 'target_body_sha256': hashlib.sha256(target).hexdigest(),
           'raw_equal_bytes': r['raw_equal_bytes'], 'relocations': rel}
    (HERE / 'bodies.bin').write_bytes(f[1])
    doc = {'crate': 'map_rows', 'windows_total': 1, 'bytes_total': e - START, 'raw_equal_bytes': r['raw_equal_bytes'], 'windows': [row]}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))
    print(hex(START), e - START, 'raw-equal', r['raw_equal_bytes'], 'operands', dict(sorted(counts.items())), 'caller site', hex(sites[0]))
    print('direct call', calls)
    print('panic Location', loc)


def verify(objdir=None):
    doc = C.verify()
    if objdir:
        o, f = function(objdir)
        assert f[1] == (HERE / 'bodies.bin').read_bytes()
    print('verified', doc['windows_total'], 'window', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')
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
