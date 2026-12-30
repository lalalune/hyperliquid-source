"""Compare compiler objects with complete #115 functions and resolve every relocation field.

census.py                 recheck census.json and bodies.bin against the target (no build needed)
census.py --write DIR     regenerate them from the objects of build.sh in DIR
census.py --register      put the windows of packet.json in its byte-window shard
"""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BINARY = 'artifacts/node/115/hl-node'
CALL, GOT, PC = (4,), (9, 41, 42), (2,)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Obj:
    """Sections, symbols and RELA fields of one ELF64 relocatable object."""

    def __init__(self, path):
        self.path = Path(path)
        d = self.d = self.path.read_bytes()
        assert d[:4] == b'\x7fELF' and d[4] == 2
        off, = struct.unpack_from('<Q', d, 40)
        n, shstr = struct.unpack_from('<HH', d, 60)
        if off and not n:
            n, = struct.unpack_from('<Q', d, off+32)
        if shstr == 0xffff:
            shstr, = struct.unpack_from('<I', d, off+40)
        self.sec = [struct.unpack_from('<IIQQQQIIQQ', d, off+64*i) for i in range(n)]
        self.rela, self.sym = {}, []
        names = self.sec[shstr][4]
        self.name = [self.cstr(names+s[0]) for s in self.sec]
        shndx = None
        for s in self.sec:
            if s[1] == 18:
                shndx = struct.unpack_from(f'<{s[5]//4}I', d, s[4])
        for i, s in enumerate(self.sec):
            if s[1] == 2:
                strings = self.sec[s[6]][4]
                for k in range(s[5]//24):
                    nm, info, _, ndx, val, size = struct.unpack_from('<IBBHQQ', d, s[4]+24*k)
                    if ndx == 0xffff:
                        ndx = shndx[k]
                    self.sym.append((self.cstr(strings+nm), info & 15, info >> 4, ndx, val, size))
            elif s[1] == 4:
                self.rela[s[7]] = i

    def cstr(self, o):
        return self.d[o:self.d.index(0, o)].decode()

    def body(self, sec):
        s = self.sec[sec]
        return bytes(s[5]) if s[1] == 8 else self.d[s[4]:s[4]+s[5]]

    def refs(self, sec):
        if sec not in self.rela:
            return []
        s = self.sec[self.rela[sec]]
        return sorted((o, info & 0xffffffff, add, info >> 32) for o, info, add in
                      struct.iter_unpack('<QQq', self.d[s[4]:s[4]+s[5]]))

    def funcs(self):
        for s in self.sym:
            if s[1] == 2 and s[3] and s[5]:
                yield s

    def code(self, s):
        return self.body(s[3])[s[4]:s[4]+s[5]]

    def fields(self, s):
        return [(o-s[4], k, a, t) for o, k, a, t in self.refs(s[3]) if s[4] <= o < s[4]+s[5]]

    def label(self, t):
        s = self.sym[t]
        return s[0] if s[1] != 3 else 'section '+self.name[s[3]]


class Target:
    def __init__(self, root='.'):
        self.d = d = (Path(root)/BINARY).read_bytes()
        assert sha(d) == SHA
        phoff, = struct.unpack_from('<Q', d, 32)
        num, = struct.unpack_from('<H', d, 56)
        self.seg = []
        for i in range(num):
            t, _, o, va, _, fsz, msz, _ = struct.unpack_from('<IIQQQQQQ', d, phoff+56*i)
            if t == 1:
                self.seg.append((va, va+fsz, o))
        shoff, = struct.unpack_from('<Q', d, 40)
        n, x = struct.unpack_from('<HH', d, 60)
        sec = [struct.unpack_from('<IIQQQQIIQQ', d, shoff+64*i) for i in range(n)]
        nm = {d[sec[x][4]+s[0]:d.index(0, sec[x][4]+s[0])].decode(): s for s in sec}
        self.rel, self.imp = {}, {}
        ds, st = nm['.dynsym'], nm['.dynstr']
        for r in ('.rela.dyn', '.rela.plt'):
            s = nm[r]
            for o, info, a in struct.iter_unpack('<QQq', d[s[4]:s[4]+s[5]]):
                if info & 0xffffffff == 8:
                    self.rel[o] = a
                elif info >> 32:
                    p = st[4]+struct.unpack_from('<I', d, ds[4]+24*(info >> 32))[0]
                    self.imp[o] = d[p:d.index(0, p)].decode()
        self.end = {}
        for line in (Path(root)/'work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines():
            if line.startswith('0x'):
                r = line.split('\t')
                self.end[int(r[0], 16)] = int(r[1], 16)

    def read(self, a, n):
        for lo, hi, o in self.seg:
            if lo <= a < hi:
                return self.d[o+a-lo:min(o+a-lo+n, o+hi-lo)]
        return b''

    def stub(self, a):
        if self.read(a, 2) == b'\xff\x25':
            return self.imp.get(a+6+struct.unpack('<i', self.read(a+2, 4))[0])


def source_path(b):
    """(crate, file) of a Rust source path, for file names built below different roots."""
    s = b.rstrip(b'\0').decode('ascii', 'replace')
    if not re.fullmatch(r'[\w./+-]+\.rs', s):
        return None
    m = re.search(r'/library/(.*)$', s) if s.startswith('/rustc/') or '/rustlib/' in s else \
        re.search(r'(?:registry/src/[^/]+/|z_vendor/|z_forks/|/vendor/|^)([^/]+/.*)$', s)
    if not m:
        return None
    crate, file = m[1].split('/', 1)
    return re.sub(r'-\d+(\.\d+)*$', '', crate), file


class Check:
    """Symbol bindings and data shared by all functions of one object set."""

    def __init__(self, t):
        self.t, self.bind, self.notes, self.open = t, {}, {}, {}

    def data(self, obj, sec, off, va, depth=0, limit=None):
        """Compare one object data symbol/section tail at va; return '' or the first difference."""
        t, body = self.t, obj.body(sec)
        if not limit and obj.sec[sec][2] & 0x10:    # mergeable: one string or one constant
            limit = body.index(0, off)+1 if obj.sec[sec][2] & 0x20 else off-off % obj.sec[sec][9]+obj.sec[sec][9]
        refs = {o: (k, a, s) for o, k, a, s in obj.refs(sec)}
        stop = limit if limit else len(body)
        raw = t.read(va, stop-off)
        if obj.sec[sec][1] == 8:
            return ''
        if len(raw) < stop-off:
            return 'short data'
        o = off
        while o < stop:
            if o in refs:
                k, a, s = refs[o]
                sym = obj.sym[s]
                if k == 1:
                    dest = t.rel.get(va+o-off)
                    if dest is None:
                        return f'no dynamic relocation at {va+o-off:#x}'
                    if sym[1] == 2 or (sym[3] == 0):
                        bad = self.name(sym[0], dest)
                        if bad:
                            return bad
                    elif obj.name[sym[3]].startswith('.text'):
                        pass
                    else:
                        size = None
                        if o+16 <= stop and obj.name[sym[3]].startswith('.rodata'):
                            n, = struct.unpack_from('<Q', body, o+8)
                            m, = struct.unpack_from('<Q', t.read(va+o-off+8, 8))
                            mine, theirs = obj.body(sym[3])[sym[4]+a:][:n], t.read(dest, m)
                            p = source_path(mine) if o+8 not in refs else None
                            if p:
                                if p != source_path(theirs):
                                    return f'source path {mine!r} {theirs!r}'
                                self.notes.setdefault('locations', set()).add(
                                    '/'.join(p)+':%d:%d' % struct.unpack_from('<II', t.read(va+o-off+16, 8)))
                                o += 16
                                continue
                            size = sym[4]+a+n if n == m and o+8 not in refs and n <= len(obj.body(sym[3])) else None
                        if depth < 6:
                            bad = self.data(obj, sym[3], sym[4]+a, dest, depth+1, size)
                            if bad:
                                return bad
                    o += 8
                    continue
                if k == 2:   # switch table entry
                    mine = None
                    got = struct.unpack_from('<i', raw, o-off)[0]
                    self.table.append((o, s, a, va, got, off))
                    o += 4
                    continue
                return f'data relocation kind {k}'
            if body[o] != raw[o-off]:
                return f'data byte {o-off} of {obj.name[sec]} at {va:#x}'
            o += 1
        return ''

    def name(self, name, dest):
        old = self.bind.setdefault(name, dest)
        if old != dest:
            # Compilers keep several private copies of one generic; allow only byte-equal ones.
            e = self.t.end
            if not (old in e and dest in e and e[old]-old == e[dest]-dest):
                return f'{name} binds {old:#x} and {dest:#x}'
        return ''

    def function(self, obj, s, va):
        t = self.t
        code, end = obj.code(s), t.end.get(va)
        if end is None or end-va != len(code):
            return dict(error=f'extent {len(code)} / {(end or va)-va}')
        raw = t.read(va, len(code))
        fields = obj.fields(s)
        mask = {o+i for o, *_ in fields for i in range(4)}
        gap = [i for i in range(len(code)) if code[i] != raw[i] and i not in mask]
        if gap:
            return dict(error=f'{len(gap)} bytes outside fields', gap=gap)
        rows, self.notes = [], {}
        for o, k, a, x in fields:
            sym, name = obj.sym[x], obj.label(x)
            disp, = struct.unpack_from('<i', raw, o)
            dest = va+o+disp-a
            row = dict(offset=o, kind=k, width=4, addend=a, symbol=name, symbol_va=dest)
            if o in self.open:
                rows.append(dict(row, open=self.open[o]))
                continue
            self.table = []
            bad = ''
            if k in CALL or k in GOT:
                real = dest
                if k in GOT:
                    if dest in t.imp:
                        real = None
                        if t.imp[dest] != name:
                            bad = f'import {t.imp[dest]} for {name}'
                    elif dest not in t.rel:
                        bad = f'no GOT slot at {dest:#x}'
                    else:
                        real = t.rel[dest]
                elif t.stub(dest):
                    real = None
                    if t.stub(dest) != name:
                        bad = f'stub {t.stub(dest)} for {name}'
                if real is not None and not bad:
                    row['resolved'] = real
                    if sym[3] and not obj.name[sym[3]].startswith('.text'):
                        bad = self.data(obj, sym[3], sym[4], real)
                    elif real in t.end:
                        bad = self.name(name if a == -4 or k in GOT else name+f'+{a+4}', real)
                    elif sym[3] == 0 and not t.read(real, 1):
                        pass
                    elif sym[3] == 0:
                        row['open'] = 'external data symbol'
                    else:
                        bad = f'{real:#x} is not a function'
            elif k == 2:
                if sym[3] == 0:
                    bad = self.name(name, dest)
                    row['open'] = 'external symbol'
                elif obj.name[sym[3]].startswith('.text'):
                    bad = '' if sym[3] == s[3] else self.name(name, dest)
                    if sym[3] == s[3] and dest-va != sym[4]-s[4]:
                        bad = 'local code address'
                else:
                    # a+4 is the distance into the symbol the instruction reads
                    delta = 0
                    if sym[1] == 3:
                        delta, row['symbol_va'] = a+4, dest
                    size = sym[4]+sym[5] if sym[5] else None
                    bad = self.data(obj, sym[3], sym[4]+delta, dest+delta, 0, size)
                    for oo, ss, aa, base, got, off in self.table:
                        q = obj.sym[ss]
                        want = q[4]+aa-(oo-off) if q[3] == s[3] else None
                        if want is None or base+got-va != want-s[4]:
                            bad = f'switch table entry {(oo-off)//4}'
                            break
                    if self.table:
                        row['switch_entries'] = len(self.table)
            elif k == 23:
                base = disp-a
                row.pop('symbol_va')
                row['tls_base'] = base
                bad = '' if -(1 << 31) <= base < 0 and self.bind.setdefault('tls '+name, base) == base else 'TLS offset'
            else:
                bad = f'field kind {k}'
            if bad:
                return dict(error=f'field +{o}: {bad}')
            rows.append(row)
        equal = sum(x == y for x, y in zip(code, raw))
        return dict(start=va, end=end, bytes=len(code), symbol=s[0], raw_equal_bytes=equal,
                    relocations=rows, target_body_sha256=sha(raw), source_body_sha256=sha(code),
                    locations=sorted(self.notes.get('locations', ())), code=code)


def spec():
    return json.loads((HERE/'packet.json').read_text(encoding="utf-8"))


WINDOW_PREFIX = spec()['prefix'] if (HERE/'packet.json').exists() else 'x'


def generate(out):
    p, t = spec(), Target()
    rows, bodies, checks = [], bytearray(), {}
    for w in p['windows']:
        va = int(w['start'], 16)
        found = []
        for label in w['builds']:
            hits = []
            for path in sorted(Path(out, label).glob(w['objects'])):
                if path.open('rb').read(4) != b'\x7fELF':
                    continue    # LLVM bitcode kept by save-temps
                obj = Obj(path)
                for s in obj.funcs():
                    if re.search(w['symbol'], s[0]) and s[5] == t.end[va]-va:
                        hits.append((obj, s))
            good = []
            for obj, s in hits:
                check = checks.setdefault((label, w.get('group', '')), Check(t))
                check.open = {int(o): why for o, why in w.get('open', {}).items()}
                r = check.function(obj, s, va)
                if 'error' not in r:
                    good.append(r)
                elif len(hits) == 1:
                    raise SystemExit(f'{w["start"]} {label}: {r["error"]}')
            assert good, (w['start'], label, len(hits))
            found.append(good[0])
        first = found[0]
        for other in found[1:]:
            assert (other['code'], [r['offset'] for r in other['relocations']]) == \
                (first['code'], [r['offset'] for r in first['relocations']]), 'builds differ'
        code = first.pop('code')
        first.update(label=w['label'], builds=w['builds'], source_offset=len(bodies))
        bodies += code
        rows.append(first)
    doc = dict(target_sha256=SHA, records=rows)
    (HERE/'bodies.bin').write_bytes(bodies)
    (HERE/'census.json').write_text(json.dumps(doc, indent=1, sort_keys=True)+'\n', encoding="utf-8")


def recheck():
    p, t = spec(), Target()
    doc = json.loads((HERE/'census.json').read_text(encoding="utf-8"))
    bodies = (HERE/'bodies.bin').read_bytes()
    sys.path.insert(0, 'tools')
    from byte_progress import compare
    assert doc['target_sha256'] == SHA
    assert [int(w['start'], 16) for w in p['windows']] == [r['start'] for r in doc['records']]
    total = 0
    for r in doc['records']:
        va, n = r['start'], r['end']-r['start']
        code = bodies[r['source_offset']:r['source_offset']+n]
        raw = t.read(va, n)
        assert t.end[va] == r['end'] and sha(raw) == r['target_body_sha256'] and sha(code) == r['source_body_sha256']
        res = compare(code, raw, r['relocations'])
        assert res['relocation_qualified'] and res['raw_equal_bytes'] == r['raw_equal_bytes']
        linked = bytearray(code)
        for f in r['relocations']:
            o = f['offset']
            struct.pack_into('<i', linked, o, f['symbol_va']+f['addend']-va-o if f['kind'] != 23 else
                             f['tls_base']+f['addend'])
            if 'resolved' in f and f['kind'] in GOT:
                assert t.rel[f['symbol_va']] == f['resolved']
            if f['kind'] in GOT and f['symbol_va'] in t.imp:
                assert t.imp[f['symbol_va']] == f['symbol']
        assert linked == raw
        # Negative controls: shifted, shortened and single-bit corrupted targets fail.
        assert t.read(va+1, n) != linked and t.read(va-1, n) != linked
        fields = {f['offset']+i for f in r['relocations'] for i in range(4)}
        o = next(i for i in range(n) if i not in fields)
        bad = bytearray(raw)
        bad[o] ^= 1
        assert not compare(code, bytes(bad), r['relocations'])['relocation_qualified']
        twins = [a for a, e in t.end.items() if e-a == n and a != va and t.read(a, 12) == raw[:12]
                 and compare(code, t.read(a, n), r['relocations'])['relocation_qualified']]
        total += n
        print(f"{va:#x}..{r['end']:#x} {n} bytes, raw {r['raw_equal_bytes']}, "
              f"{len(r['relocations'])} fields resolved, twins {[hex(a) for a in twins]}")
    assert total == len(bodies)
    print(len(doc['records']), 'functions', total, 'bytes')


def windows():
    p = spec()
    doc = json.loads((HERE/'census.json').read_text(encoding="utf-8"))
    base = HERE.relative_to(Path.cwd()).as_posix()
    rows = []
    for i, (w, r) in enumerate(zip(p['windows'], doc['records'], strict=True)):
        n = r['end']-r['start']
        row = dict(id=f"{WINDOW_PREFIX}{r['start']:x}", label=w['label'], target='node115',
                   component=w['component'], start=r['start'], end=r['end'],
                   target_body_sha256=r['target_body_sha256'], source_kind='Rust 1.95.0',
                   boundary_basis='Complete FDE and STT_FUNC', evidence=base+'/census.json',
                   source=dict(path=base+'/bodies.bin', encoding='binary', offset=r['source_offset'],
                               length=n, body_sha256=r['source_body_sha256']),
                   relocations=dict(path=base+'/census.json', pointer=['records', i, 'relocations']))
        if w.get('dependency'):
            row['dependency'] = w['dependency']
        rows.append(row)
    pins = {base+'/'+f: sha((HERE/f).read_bytes()) for f in ('census.json', 'bodies.bin')}
    return rows, pins, p['shard']


if __name__ == '__main__':
    if '--write' in sys.argv:
        generate(sys.argv[sys.argv.index('--write')+1])
    recheck()
    if '--register' in sys.argv:
        sys.path.insert(0, 'tools')
        from vaults_registry_i3925 import upsert_windows
        rows, pins, shard = windows()
        print(upsert_windows(rows, shard=shard, evidence=pins))
