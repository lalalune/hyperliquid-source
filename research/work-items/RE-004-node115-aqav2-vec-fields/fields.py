"""Aqav2TokenInfo wo and h field writers of node #115 for rmp_serde::Serializer<Vec<u8>>, rebuilt from src/main.rs.

fields.py --write OBJDIR | --register | --verify [--rebuild OBJDIR]
OBJDIR is the release deps directory of a RUSTFLAGS=-Csave-temps build (see README Replay).
The comparison is tools/byte_progress.compare through RE-008-alt-state-decoders/census.py.
"""
import argparse, glob, hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C
import capstone

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

C.HERE = HERE
CRATE = 'aqav2_vec_fields'
KEY = {'wo': ['byte ptr [r8 + rax], 0xa2', 'word ptr [r8 + rax], 0x6f77'], 'h': ['byte ptr [rcx + rax], 0xa1', 'byte ptr [rcx + rax], 0x68']}
TARGETS = [(0x293efb0, 'wo'), (0x293ff10, 'h'), (0x3d307e0, 'wo'), (0x3d318d0, 'h'), (0x5aae4a0, 'wo'), (0x5aaf780, 'h')]
LABEL = 'rmp-serde 1.3.0 Compound<Vec<u8>>::serialize_field, Aqav2TokenInfo {} field (L1Map rows as seq)'


def functions(objdir):
    out = []
    for p in sorted(glob.glob(f'{objdir}/{CRATE}-*.{CRATE}.*-cgu.*.rcgu.o')):
        o = C.Obj(p)
        out += [(o, f) for f in o.funcs if '15serialize_field' in f[0]]
    return out


def callees(t, a, fn):
    out = []
    for off, kind, sym, addend in fn[2]:
        dest = a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0]
        out.append((off, sym.name, dest))
    return out


def write(objdir):
    t = C.Target()
    funcs = functions(objdir)
    pool, rows, offsets = b'', [], {}
    for a, key in sorted(TARGETS):
        e = t.fde[a]
        target = t.read(a, e - a)
        hits = []
        for o, f in funcs:
            rel = [{'offset': off, 'type': k, 'addend': ad} for off, k, s, ad in f[2]]
            if len(f[1]) == e - a and C.byte_progress.compare(f[1], target, rel)['relocation_qualified']:
                hits.append((o, f, rel))
        (o, f, rel), = hits
        counts, bad, _ = C.operand_check(t, o, f, a)
        assert not bad, (hex(a), bad)
        names = callees(t, a, f)
        assert [n.count('collect_seq') for _, n, _ in names] == [1, 0, 0], names
        assert all('do_reserve_and_handle' in n for _, n, _ in names[1:]), names
        assert names[1][2] == names[2][2] and all(d in t.fde for _, _, d in names)
        stores = [i.op_str for i in MD.disasm(target, a) if i.mnemonic == 'mov' and i.op_str.endswith(('0xa2', '0x6f77', '0xa1', '0x68'))]
        assert stores == KEY[key], stores
        r = C.byte_progress.compare(f[1], target, rel)
        if f[1] not in offsets:
            offsets[f[1]] = len(pool)
            pool += f[1]
        rows.append({'start': a, 'end': e, 'component': 'foundation', 'dependency': 'vendored-crates',
                     'symbol': LABEL.format(key), 'mangled': f[0], 'field': key, 'offset': offsets[f[1]],
                     'body_sha256': hashlib.sha256(f[1]).hexdigest(),
                     'target_body_sha256': hashlib.sha256(target).hexdigest(),
                     'raw_equal_bytes': r['raw_equal_bytes'], 'relocations': rel,
                     'callees': [{'offset': off, 'symbol': n, 'target': hex(d)} for off, n, d in names]})
        print(hex(a), key, e - a, 'raw-equal', r['raw_equal_bytes'], 'operands', dict(counts),
              'callees', [hex(d) for _, _, d in names])
    (HERE / 'bodies.bin').write_bytes(pool)
    doc = {'crate': CRATE, 'windows_total': len(rows), 'bytes_total': sum(w['end'] - w['start'] for w in rows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in rows), 'windows': rows}
    (HERE / 'census.json').write_text(json.dumps(doc, indent=1, sort_keys=True) + chr(10))
    print('windows', doc['windows_total'], 'bytes', doc['bytes_total'], 'raw-equal', doc['raw_equal_bytes'],
          'distinct compiled bodies', len(offsets))


def verify(objdir=None):
    doc = C.verify()
    t = C.Target()
    for w in doc['windows']:
        for c in w['callees']:
            a = w['start'] + c['offset']
            assert hex(a + 4 + struct.unpack('<i', t.read(a, 4))[0]) == c['target']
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
