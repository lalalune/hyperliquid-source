#!/usr/bin/env python3
"""Match post-ThinLTO functions of locked harness builds against node #115 FDEs and check their referents.

  census.py --generate BUILDS   BUILDS/<label>/*.rcgu.o hold one build each; writes census.json, bodies.bin
  census.py --replay BUILDS     re-derives every record from fresh builds and compares with census.json
  census.py --verify            replays the stored bodies against the target (no build needed)
"""
import argparse, bisect, collections, hashlib, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, relaxation_bytes  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PACKET = 'research/work-items/' + HERE.name
CONF = json.loads((HERE / 'config.json').read_text())
WINDOW_PREFIX = CONF['prefix']
KINDS = (2, 4, 9, 19, 22, 23, 41, 42)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Node:
    def __init__(self):
        self.d = d = (ROOT / TARGET).read_bytes()
        assert sha(d) == TARGET_SHA256
        e = ELFFile(open(ROOT / TARGET, 'rb'))
        self.seg = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in e.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.rel, self.imp = {}, {}
        for s in e.iter_sections():
            if s['sh_type'] == 'SHT_RELA':
                dyn = e.get_section(s['sh_link'])
                for off, info, add in struct.iter_unpack('<QQq', s.data()):
                    if info & 0xffffffff == 8:
                        self.rel[off] = add
                    elif info >> 32:
                        self.imp[off] = dyn.get_symbol(info >> 32).name
        from fde_extents import fde_extents
        self.fde = {f['start']: f['end'] for f in fde_extents(d)[1] if f['section'] == '.text'}

    def read(self, a, n):
        for v, z, o in self.seg:
            if v <= a and a + n <= v + z:
                return self.d[o + a - v:o + a - v + n]
        return None


class Build:
    """All functions and data of the final ThinLTO objects of one build."""
    def __init__(self, path):
        self.fn, self.obj, self.where = {}, {}, {}
        for p in sorted(path.glob('*.rcgu.o')):
            n = p.name
            # rustc -C save-temps: <bin>-<hash>.<unit>.rcgu.o are the driver's own units and
            # <bin>-<hash>.<unit>.rcgu.o.rcgu.o the upstream units, both after ThinLTO.
            own = '.' + n.split('-')[0] + '.' in n
            if 'thin-lto-after' in n or not (own or n.endswith('.rcgu.o.rcgu.o')):
                continue
            f = open(p, 'rb')
            if f.read(4) != b'\x7fELF':
                continue
            e = ELFFile(f)
            st = e.get_section_by_name('.symtab')
            if not st:
                continue
            secs = list(e.iter_sections())
            syms = list(st.iter_symbols())
            shx = next((s for s in secs if s['sh_type'] == 'SHT_SYMTAB_SHNDX'), None)
            idx = [shx.get_section_index(i) if shx is not None and y['st_shndx'] == 'SHN_XINDEX' else y['st_shndx']
                   for i, y in enumerate(syms)]
            rel = collections.defaultdict(list)
            for s in secs:
                if s['sh_type'] == 'SHT_RELA':
                    for off, info, add in struct.iter_unpack('<QQq', s.data()):
                        rel[s['sh_info']].append((off, info & 0xffffffff, info >> 32, add))
            self.obj[n] = secs, syms, idx, rel
            for i, y in enumerate(syms):
                if y.name and isinstance(idx[i], int) and y['st_info']['bind'] != 'STB_LOCAL':
                    self.where.setdefault(y.name, (n, i))
                if y['st_info']['type'] == 'STT_FUNC' and y['st_size'] and isinstance(idx[i], int):
                    self.fn.setdefault(y.name, []).append((n, i))

    def body(self, n, i):
        secs, syms, idx, rel = self.obj[n]
        y, s = syms[i], idx[i]
        v, z = y['st_value'], y['st_size']
        b = secs[s].data()[v:v + z]
        return b, sorted((o - v, t, k, a) for o, t, k, a in rel.get(s, ()) if v <= o < v + z)

    def symbol(self, n, k):
        """(name, defining object, symbol index or None) of a relocation symbol."""
        secs, syms, idx, _ = self.obj[n]
        y = syms[k]
        if isinstance(idx[k], int):
            return y.name or secs[idx[k]].name, n, k
        return (y.name,) + self.where.get(y.name, (None, None))


def masked(b, rels):
    m = bytearray(b)
    for o, t, *_ in rels:
        m[o:o + 4] = bytes(4)
    return bytes(m)


def fields(body, target, rels):
    out = []
    for o, t, _, a in rels:
        if t not in KINDS:
            return None
        r = dict(offset=o, width=4, kind=t, addend=a)
        if t in (19, 22, 41, 42):
            for name in (TLS_RELAXATIONS if t in (19, 22) else RELAXATIONS):
                if relaxation_bytes(body, target, o, t, name) is not None:
                    r['relaxation'] = name
                    break
            else:
                if t in (19, 22):
                    return None
        out.append(r)
    return out


def referents(node, build, n, start, target, rels):
    """Resolve every relocation in the target and compare the referent with the build's own definition."""
    seen, back, rows = {}, {}, {}
    for o, t, k, a in rels:
        if t in (19, 22, 23):
            continue
        name, on, oi = build.symbol(n, k)
        key = (on or '', oi if on == n else -1, name)
        s = start + o + struct.unpack_from('<i', target, o)[0] - a
        if t in (9, 41, 42):
            mod = target[o - 1] >> 6
            op = target[o - 2]
            # a linker may relax mov/lea and call forms; otherwise the field names a GOT slot
            if not (t in (41, 42) and (op == 0x8d or (op == 0x67 and target[o - 1] == 0xe8))):
                if s in node.imp:
                    s = node.imp[s]
                elif s in node.rel:
                    s = node.rel[s]
                else:
                    return None, 'unresolved slot %x' % s
        if seen.setdefault(key, s) != s:
            return None, 'symbol %s has two targets' % name
        if back.setdefault(s, key) != key:
            rows[key] = 'shared'
        if key in rows:
            continue
        rows[key] = classify(node, build, name, on, oi, s)
    return seen, rows


def classify(node, build, name, on, oi, s):
    if isinstance(s, str):
        return 'import' if s == name else 'import-mismatch %s %s' % (name, s)
    if on is None:
        # defined in the precompiled standard library or libjemalloc, which are not among the LTO objects
        return 'external'
    secs, syms, idx, rel = build.obj[on]
    y = syms[oi]
    if y['st_info']['type'] == 'STT_FUNC':
        b, r = build.body(on, oi)
        if s not in node.fde:
            return 'code-no-fde'
        if node.fde[s] - s != len(b):
            return 'code-other-size'
        return 'code-equal' if masked(node.read(s, len(b)), r) == masked(b, r) else 'code-other-bytes'
    sec = secs[idx[oi]]
    if sec['sh_type'] == 'SHT_NOBITS':
        return 'bss'
    v, z = y['st_value'], y['st_size'] or sec['sh_size'] - y['st_value']
    b = sec.data()[v:v + z]
    r = [(o - v, t, k, a) for o, t, k, a in rel.get(idx[oi], ()) if v <= o < v + z]
    got = node.read(s, len(b))
    if len(b) == 24 and len(r) == 1 and got and s in node.rel:
        n1, l1, c1 = struct.unpack_from('<QII', b, 8)
        n2, l2, c2 = struct.unpack_from('<QII', got, 8)
        secs2, syms2, idx2, _ = build.obj[on]
        p1 = secs2[idx2[r[0][2]]].data()[syms2[r[0][2]]['st_value'] + r[0][3]:][:n1] if isinstance(idx2[r[0][2]], int) else b''
        p2 = node.read(node.rel[s], n2) if 0 < n2 < 300 else None
        if p1.endswith(b'.rs') and p2 and p2.endswith(b'.rs'):
            tail = lambda p: b'/'.join(p.split(b'/src/')[-1:])
            if tail(p1) == tail(p2):
                return 'location-equal' if (l1, c1) == (l2, c2) else 'location-line %s:%d:%d %d:%d' % (tail(p2).decode(), l2, c2, l1, c1)
            return 'location-other-file'
    if got is None:
        return 'data-out-of-file'
    m = bytearray(b); g = bytearray(got)
    for o, *_ in r:
        m[o:o + 8] = bytes(8); g[o:o + 8] = bytes(8)
    return 'data-equal' if m == g else 'data-differs'


def occupied():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    w = []
    for p in ['research/byte-windows.json'] + reg.get('shards', []):
        w += [(x['start'], x['end']) for x in json.loads((ROOT / p).read_text())['windows']
              if x.get('target') == 'node115' and not x['id'].startswith(WINDOW_PREFIX)]
    w.sort()
    st = [a for a, _ in w]
    def hit(a, b):
        i = bisect.bisect_right(st, a)
        return bool(i and w[i - 1][1] > a or i < len(w) and w[i][0] < b)
    return hit


def clean(sym):
    return re.sub(r'\.llvm\.\d+$', '', sym)


def crate(sym):
    """Crate whose source defines the body: drop glue and core/alloc generics belong to the sysroot."""
    if sym.startswith('_ZN4core') or 'drop_in_place' in sym:
        return 'core'
    if sym.startswith('_ZN5alloc'):
        return 'alloc'
    m = re.match(r'_ZN\d+_\$LT\$(.*)', sym)
    s = m.group(1) if m else re.sub(r'^_ZN\d+', '', sym)
    if sym.startswith('_ZN') and not m:
        k = int(re.match(r'_ZN(\d+)', sym).group(1))
        return s[:k]
    if m and s.startswith(('T$u20$as', 'T$GT')):
        return re.search(r'as\$u20\$([a-z0-9_]+)\.\.', s).group(1)
    return re.match(r'&?(?:RF)?([A-Za-z0-9_]+)', s).group(1)


def scan(node, builds):
    hit = occupied()
    size = collections.defaultdict(list)
    for a, b in node.fde.items():
        if b - a >= CONF['min_bytes'] and not hit(a, b):
            size[b - a].append(a)
    best = {}
    for label in sorted(p.name for p in sorted(builds.iterdir()) if p.is_dir()):
        b = Build(builds / label)
        for name in sorted(b.fn):
            if name.startswith(tuple(CONF['skip'])):
                continue
            for n, i in b.fn[name]:
                z = b.obj[n][1][i]['st_size']
                if z not in size:
                    continue
                body, rels = b.body(n, i)
                m = None
                for a in size[z]:
                    t = node.read(a, z)
                    if m is None:
                        m = masked(body, rels)
                    if masked(t, rels) != m:
                        continue
                    f = fields(body, t, rels)
                    if f is None or z - 4 * len(f) < 36:
                        continue
                    res = compare(body, t, f)
                    if not res['relocation_qualified']:
                        continue
                    seen, rows = referents(node, b, n, a, t, rels)
                    if seen is None:
                        continue
                    c = collections.Counter(v.split(' ')[0] for v in rows.values())
                    bad = sum(v for k, v in c.items() if k not in ('code-equal', 'location-equal', 'data-equal', 'import', 'bss', 'external'))
                    k = (bad, label, name)
                    if a not in best or k < best[a][0]:
                        best[a] = k, label, name, body, f, res, c, sorted(v for v in rows.values() if ' ' in v), t
    return best


def records(best):
    pool, off, out = bytearray(), {}, []
    for a in sorted(best):
        _, label, name, body, f, res, c, notes, t = best[a]
        h = sha(body)
        if h not in off:
            off[h] = len(pool)
            pool += body
        out.append(dict(id=WINDOW_PREFIX + '%x' % a, start=a, end=a + len(body), bytes=len(body), build=label,
                        source_symbol=clean(name), crate=crate(name), source_offset=off[h], source_body_sha256=h,
                        target_body_sha256=sha(t), raw_equal_bytes=res['raw_equal_bytes'],
                        non_relocation_bytes=res['non_relocation_bytes'], referents=dict(sorted(c.items())),
                        referent_notes=notes, relocations=f))
    return out, bytes(pool)


def verify(node):
    doc = json.loads((HERE / 'census.json').read_text())
    pool = (HERE / 'bodies.bin').read_bytes()
    assert doc['target_sha256'] == TARGET_SHA256
    total = 0
    for r in doc['records']:
        b = pool[r['source_offset']:r['source_offset'] + r['bytes']]
        t = node.read(r['start'], r['bytes'])
        assert node.fde[r['start']] == r['end'] and sha(b) == r['source_body_sha256'] and sha(t) == r['target_body_sha256']
        res = compare(b, t, r['relocations'])
        assert res['relocation_qualified'] and res['raw_equal_bytes'] == r['raw_equal_bytes']
        # controls: a flipped fixed byte, a dropped relocation and a shifted target must all fail
        cov = {x for f in r['relocations'] for x in range(f['offset'] - 3, f['offset'] + 4)}
        fixed = next(i for i in range(len(b)) if i not in cov)
        bad = bytearray(b); bad[fixed] ^= 1
        assert not compare(bytes(bad), t, r['relocations'])['relocation_qualified']
        live = [f for f in r['relocations'] if b[f['offset']:f['offset'] + 4] != t[f['offset']:f['offset'] + 4]]
        if live and 'relaxation' not in live[0] and live[0]['kind'] in (2, 9):
            assert not compare(b, t, [f for f in r['relocations'] if f is not live[0]])['relocation_qualified']
        s = node.read(r['start'] + 1, r['bytes'])
        try:
            assert not compare(b, s, r['relocations'])['relocation_qualified']
        except ValueError:
            pass
        total += r['bytes']
        print('%#x %6d raw %6d fixed %6d/%d %-7s %s %s' % (r['start'], r['bytes'], r['raw_equal_bytes'], r['non_relocation_bytes'],
              r['non_relocation_bytes'], r['build'], json.dumps(r['referents'], separators=(',', ':')), r['source_symbol'][:90]))
        for x in r['referent_notes']:
            print('    ', x)
    print('%d functions, %d bytes, relocation-qualified; controls rejected' % (len(doc['records']), total))


def build_delta(recs, bodies_sha, census_sha):
    win = []
    for i, r in enumerate(recs):
        if r['start'] in CONF.get('unregistered', ()):  # compared here, claimed by another worker
            continue
        dep = 'rust-core' if r['crate'] == 'core' else 'rust-alloc' if r['crate'] == 'alloc' else 'vendored-crates'
        win.append(dict(id=r['id'], label='%s %s (%#x)' % (CONF['crates'].get(r['crate'], r['crate']), r['source_symbol'][:110], r['start']),
                        component='foundation', dependency=dep, target='node115', start=r['start'], end=r['end'],
                        target_body_sha256=r['target_body_sha256'],
                        source=dict(path=PACKET + '/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['bytes'],
                                    body_sha256=r['source_body_sha256']),
                        source_kind=CONF['source_kind'],
                        boundary_basis='Complete .text FDE; STT_FUNC of the same length in the post-ThinLTO objects of the locked harness',
                        evidence=PACKET + '/census.json',
                        relocations=dict(path=PACKET + '/census.json', pointer=['records', i, 'relocations'])))
        if not r['relocations']:
            del win[-1]['relocations']
    return dict(schema_version=1, packet=PACKET, target_sha256=TARGET_SHA256, windows=win,
                evidence_sha256={PACKET + '/census.json': census_sha, PACKET + '/bodies.bin': bodies_sha})


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', type=Path); ap.add_argument('--replay', type=Path); ap.add_argument('--verify', action='store_true')
    A = ap.parse_args()
    node = Node()
    if A.generate or A.replay:
        recs, pool = records(scan(node, A.generate or A.replay))
        doc = dict(target=TARGET, target_sha256=TARGET_SHA256, records=recs)
        text = json.dumps(doc, indent=1) + '\n'
        if A.generate:
            (HERE / 'census.json').write_text(text); (HERE / 'bodies.bin').write_bytes(pool)
        else:
            old = json.loads((HERE / 'census.json').read_text())
            assert old == json.loads(text) and pool == (HERE / 'bodies.bin').read_bytes()
            print('replay: %d records and bodies.bin reproduced' % len(recs))
    if A.verify or A.generate:
        verify(node)
