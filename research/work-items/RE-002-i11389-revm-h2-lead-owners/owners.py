"""Panic Locations and direct callers of four large revm/h2 leads of node 115 (Refs 11389).

Reads only artifacts/node/115/hl-node and the registry shards. --check compares with owners.json.
--fit DIR checks every Location (line, column) against unpacked crate sources under DIR (optional).
"""
import bisect, glob, json, struct, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
import capstone

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



LEADS = [(0x433e7a0, 22684), (0x4345480, 22298), (0x151d0f0, 21549), (0x2a66330, 17196)]
raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
secs = sections(raw)
rel = {}
for s in secs:
    if s['name'] == '.rela.dyn':
        b = raw[s['offset']:s['offset'] + s['size']]
        for i in range(0, len(b), 24):
            off, info, add = struct.unpack_from('<QQq', b, i)
            if info & 0xffffffff == 8:
                rel[off] = add

def rd(va, n):
    for s in secs:
        if s['type'] != 8 and s['address'] and s['address'] <= va < s['address'] + s['size']:
            o = s['offset'] + va - s['address']
            return raw[o:o + n]
    return None

def locations(a, n, tag='/z_vendor/'):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = set()
    for ins in md.disasm(rd(a, n), a):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                b = rd(t, 24)
                if not b:
                    continue
                p, l, line, col = struct.unpack('<QQII', b)
                p = rel.get(t, p)
                if 4 < l < 300 and 0 < line < 100000:
                    sb = rd(p, l)
                    if sb and all(32 <= c < 127 for c in sb) and (tag in sb.decode() or not tag):
                        out.add((sb.decode().split(tag)[-1] if tag else sb.decode(), line, col))
    return sorted(out)

def windows():
    ws = []
    for f in sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.load(open(f), object_pairs_hook=_strict_object_pairs_264_2334).get('windows', []):
            if w.get('target', 'node115') == 'node115' and isinstance(w.get('start'), int):
                ws.append((w['start'], w['end'], w['id'], w.get('component'), w.get('dependency')))
    ws.sort()
    return ws

def callers(targets):
    (text,) = [s for s in secs if s['name'] == '.text']
    tx = raw[text['offset']:text['offset'] + text['size']]
    base = text['address']
    ws = windows()
    st = [w[0] for w in ws]
    out = {t: [] for t in targets}
    for i in range(len(tx) - 5):
        if tx[i] in (0xE8, 0xE9):
            d = base + i + 5 + struct.unpack_from('<i', tx, i + 1)[0]
            if d in out:
                a = base + i
                j = bisect.bisect_right(st, a) - 1
                w = ws[j] if j >= 0 and ws[j][0] <= a < ws[j][1] else None
                out[d].append({'site': hex(a), 'kind': 'call' if tx[i] == 0xE8 else 'jmp',
                               'window': w[2] if w else None, 'component': w[3] if w else None})
    return out

def build():
    cs = callers([a for a, _ in LEADS])
    res = []
    for a, n in LEADS:
        locs = locations(a, n)
        crates = sorted({l[0].split('/')[0] for l in locs})
        res.append({'start': hex(a), 'bytes': n, 'crates': crates,
                    'locations': [list(l) for l in locs], 'direct_callers': cs[a]})
    return res

def fit(src):
    res = json.loads((Path(__file__).parent / 'owners.json').read_text(), object_pairs_hook=_strict_object_pairs_264_2334)
    for r in res:
        for crate in r['crates']:
            for d in sorted(Path(src).glob(crate + '-[0-9]*')):
                good = bad = 0
                for f, line, col in r['locations']:
                    if f.split('/')[0] != crate:
                        continue
                    p = d / '/'.join(f.split('/')[1:])
                    ok = False
                    if p.exists():
                        ls = p.read_text(errors='replace').split('\n')
                        if line <= len(ls) and col - 1 < len(ls[line - 1]) and not ls[line - 1][col - 1].isspace():
                            ok = True
                    good += ok
                    bad += not ok
                print(r['start'], d.name, 'fit', good, 'miss', bad)

def caller_functions():
    import bisect, gzip
    rows = [l.rstrip('\n').split('\t') for l in
            gzip.open(ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz', 'rt')][1:]
    rows.sort(key=lambda r: int(r[0], 16))
    st = [int(r[0], 16) for r in rows]
    res = json.loads((Path(__file__).parent / 'owners.json').read_text(), object_pairs_hook=_strict_object_pairs_264_2334)
    for r in res:
        for c in r['direct_callers']:
            a = int(c['site'], 16)
            f = rows[bisect.bisect_right(st, a) - 1]
            locs = sorted({l[0] for l in locations(int(f[0], 16), int(f[2]), '') if l[0].startswith(('l1/', 'base/', 'node/'))})
            print(r['start'], 'site', c['site'], 'fn', f[0], f[2], 'owners.tsv', f[4], f[5], 'first-party', ' '.join(locs) or '-')

if __name__ == '__main__':
    if '--caller-functions' in sys.argv:
        caller_functions()
        sys.exit(0)
    if '--fit' in sys.argv:
        fit(sys.argv[sys.argv.index('--fit') + 1])
        sys.exit(0)
    res = build()
    js = json.dumps(res, indent=1) + '\n'
    p = Path(__file__).parent / 'owners.json'
    if '--check' in sys.argv:
        saved_text = p.read_text()
        saved = json.loads(saved_text, object_pairs_hook=_strict_object_pairs_264_2334)
        normalized = json.loads(js, object_pairs_hook=_strict_object_pairs_264_2334)
        for cur, old in zip(normalized, saved):
            for c, o in zip(cur.get('direct_callers', []), old.get('direct_callers', [])):
                if o.get('window') is None and c.get('site') == o.get('site'):
                    c['window'] = None
                    c['component'] = None
        if saved_text != json.dumps(normalized, indent=1) + '\n':
            print('owners.json differs'); sys.exit(1)
        print('owners.json reproduces')
    else:
        p.write_text(js)
    for r in res:
        print(r['start'], r['bytes'], 'crates', ','.join(r['crates']), 'locations', len(r['locations']),
              'callers', len(r['direct_callers']))
