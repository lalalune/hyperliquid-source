"""Static comparison of rustc-built functions with complete node #115 FDEs. No captured code runs.

verify.py             replay: check records.json and bodies.bin against the node
verify.py --rebuild   build the harness named in cases.json, select every case and require the recorded bodies
verify.py --write     rebuild and rewrite records.json and bodies.bin
verify.py --controls  replay with corrupted inputs, each of which must be rejected

A case passes when the object body and the node FDE have equal length and are equal outside the relocation fields,
every field resolves (S + A - P, through the relocated slot for GOT loads) to the address bound to its symbol in
cases.json, one symbol never has two addresses, the unwind program is equal and the exception table is byte-identical.
Read-only constants are compared by content, jump tables by the block offset of every entry, panic locations by file,
line and column (library files must agree; for first-party files the record keeps both), string slices by text and
vtables by size and alignment. Thread-local fields are accepted only as the psABI relaxations that
tools/byte_progress.py checks byte for byte.
"""
import copy, glob, hashlib, json, os, re, shutil, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare as fixed_compare  # noqa: E402
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 19: 'TLSGD', 22: 'GOTTPOFF', 23: 'TPOFF32', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
DOC = json.loads((HERE / 'cases.json').read_text())


def need(ok, *what):
    if not ok:
        raise SystemExit('REJECT ' + ' '.join(map(str, what)))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def uleb(b, i):
    v = s = 0
    while True:
        v |= (b[i] & 127) << s
        s += 7
        i += 1
        if b[i - 1] < 128:
            return v, i


LIB = [re.compile(x) for x in (r'(?:^|/)(library)()/(.+)$', r'(?:^|/)([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[^/]*)/(.+)$',
                              r'(?:^|/)z_vendor/([A-Za-z0-9_-]+)()/(.+)$', r'/checkouts/([^/]+?)-[0-9a-f]{16}/([0-9a-f]+)/(.+)$')]


def library(path):
    """(crate, version, file) of library code on any machine, or None for a file of the program itself."""
    return next((m.groups() for m in (x.search(path) for x in LIB) if m), None)


def fde_parts(sec, at):
    """(program, augmentation data offset, augmentation length, augmentation) of the FDE record at `at`."""
    n, cie = struct.unpack_from('<II', sec, at)
    c = at + 4 - cie
    aug = sec[c + 9:sec.index(0, c + 9)].decode()
    ln, i = uleb(sec, at + 16)
    return sec[i + ln:at + 4 + n].rstrip(b'\0'), i, ln, aug


class Obj:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        off, = struct.unpack_from('<Q', b, 40)
        n, x = struct.unpack_from('<HH', b, 60)
        n = n or struct.unpack_from('<Q', b, off + 32)[0]
        x = x if x != 0xffff else struct.unpack_from('<I', b, off + 40)[0]
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', b, off + 64 * i) for i in range(n)]
        self.names = [self.s(self.sh[x][4] + s[0]) for s in self.sh]
        t = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        st = self.sh[self.sh[t][6]][4]
        wide = next((s for s in self.sh if s[1] == 18), None)
        self.syms = []
        for k in range(self.sh[t][5] // 24):
            a, info, _, ndx, val, size = struct.unpack_from('<IBBHQQ', b, self.sh[t][4] + 24 * k)
            if ndx == 0xffff and wide:
                ndx, = struct.unpack_from('<I', b, wide[4] + 4 * k)
            self.syms.append((self.s(st + a), info & 15, ndx, val, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from('<QQq', b, s[4] + 24 * k)
                    self.rel.setdefault(s[7], []).append((o, inf & 0xffffffff, add, self.syms[inf >> 32]))
        # functions of this object that the compiler references through their section symbol
        self.starts = {(n, v): nm for nm, ty, n, v, z in self.syms if ty == 2 and z}
        self.unwind = {}
        for i, nm in enumerate(self.names):
            if nm == '.eh_frame':
                sec, at = self.data(i), 0
                r = {o: (add, sy) for o, _, add, sy in self.rel.get(i, [])}
                while at < len(sec):
                    ln, cie = struct.unpack_from('<II', sec, at)
                    if ln and cie:
                        add, sy = r[at + 8]
                        prog, a, al, aug = fde_parts(sec, at)
                        ld = None
                        if al:
                            la, ls = r[a]
                            ld = (ls[2], ls[3] + la)
                        self.unwind[sy[2], sy[3] + add] = (prog, ld, aug)
                    at += ln + 4

    def s(self, o):
        return self.b[o:self.b.index(0, o)].decode()

    def data(self, i):
        return b'' if self.sh[i][1] == 8 else self.b[self.sh[i][4]:self.sh[i][4] + self.sh[i][5]]

    def ref(self, sec, at):
        """(section, offset) a relocated 8-byte slot of a data section points to, or None."""
        for o, k, add, sy in self.rel.get(sec, []):
            if o == at and k == 1 and 0 < sy[2] < len(self.sh):
                return sy[2], sy[3] + add
        return None

    def text(self, sec, at, n):
        b = self.data(sec)[at:at + n]
        return b.decode('utf-8', 'replace') if len(b) == n else None

    def object(self, sec, at, size):
        """What a relocated constant is: a panic location, a string slice or a vtable."""
        p, b = self.ref(sec, at), self.data(sec)[at:at + size]
        if p and size in (16, 24) and self.names[p[0]].startswith('.rodata'):
            t = self.text(*p, struct.unpack_from('<Q', b, 8)[0])
            if t is not None and size == 24:
                return dict(kind='location', file=t.rstrip('\0').removeprefix(f'{ROOT}/'), line=struct.unpack_from('<I', b, 16)[0], column=struct.unpack_from('<I', b, 20)[0])
            if t is not None:
                return dict(kind='text', text=t)
        if size >= 24 and (not p or self.sh[p[0]][2] & 4):
            n, al = struct.unpack_from('<QQ', b, 8)
            if al in (1, 2, 4, 8, 16, 32, 64):
                return dict(kind='vtable', size=n, align=al)
        return None

    def table(self, sec, at, end, fn, val):
        """Block offsets of a jump table of 32-bit entries, or None."""
        r = {o: (add, sy) for o, k, add, sy in self.rel.get(sec, []) if at <= o < end and k == 2}
        out = []
        for o in range(at, end, 4):
            if o not in r or r[o][1][2] != fn:
                break
            out.append(r[o][1][3] + r[o][0] - (o - at) - val)
        return out or None

    def funcs(self):
        lsda = sorted(l for _, l, _ in self.unwind.values() if l)
        for nm, ty, ndx, val, size in self.syms:
            if ty != 2 or not size or not 0 < ndx < len(self.sh):
                continue
            rel, here = [], [x for x in sorted(self.rel.get(ndx, []), key=lambda x: x[0]) if val <= x[0] < val + size]
            into = {}
            for o, k, add, sy in here:
                if 0 < sy[2] < len(self.sh) and (not sy[0] or sy[1] == 3):
                    into.setdefault(sy[2], set()).add(sy[3] + add + 4)
            for o, k, add, sy in here:
                d = dict(offset=o - val, kind=k, addend=add, symbol=sy[0] or self.starts.get((sy[2], sy[3] + add + 4)) or self.names[sy[2]])
                if (not sy[0] or sy[1] == 3) and k in (2, 4):  # relative to a section: the place itself, not the section, is compared
                    d['place'] = True
                if 0 < sy[2] < len(self.sh):
                    at = sy[3] + (add + 4 if not sy[0] or sy[1] == 3 else 0)
                    end = self.sh[sy[2]][5]
                    if self.names[sy[2]].startswith('.rodata'):
                        tb = self.table(sy[2], at, min([x for x in into.get(sy[2], ()) if x > at] + [end]), ndx, val) if k == 2 else None
                        if tb:
                            d['table'] = tb
                        elif not any(at <= x[0] < at + (sy[4] or 1) for x in self.rel.get(sy[2], [])):
                            # pooled constants carry no symbol size; their merge section gives the entry size
                            n = sy[4] or self.sh[sy[2]][9] or end - at
                            d['data'] = self.data(sy[2])[at:at + n].hex()
                    elif self.names[sy[2]].startswith('.data.rel.ro') and (sy[4] or sy[1] == 3) and add in (-4, 0, 4 * (k != 2) - 4):
                        x = self.object(sy[2], at, sy[4] or end - at)
                        if x:
                            d['object'] = x
                rel.append(d)
            prog, ld, aug = self.unwind.get((ndx, val), (b'', None, ''))
            table = b''
            if ld:
                nxt = [x[1] for x in lsda if x[0] == ld[0] and x[1] > ld[1]]
                table = self.data(ld[0])[ld[1]:min(nxt or [self.sh[ld[0]][5]])]
            yield nm, dict(body=self.data(ndx)[val:val + size], rel=rel, cfi=prog, lsda=table, augmentation=aug)


class Node:
    def __init__(self):
        d = self.d = ELF.read_bytes()
        need(sha(d) == SHA, 'node digest')
        ph, sh = struct.unpack_from('<QQ', d, 32)
        pn, = struct.unpack_from('<H', d, 56)
        n, = struct.unpack_from('<H', d, 60)
        P = [struct.unpack_from('<IIQQQQQQ', d, ph + 56 * i) for i in range(pn)]
        self.seg = [(p[3], p[5], p[2]) for p in P if p[0] == 1]
        self.rel = {}
        S = [struct.unpack_from('<IIQQQQIIQQ', d, sh + 64 * i) for i in range(n)]
        for s in S:
            if s[1] == 4:
                y = S[s[6]]
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from('<QQq', d, s[4] + 24 * k)
                    if inf & 0xffffffff == 8:
                        self.rel[o] = add
                    elif inf >> 32:
                        a, = struct.unpack_from('<I', d, y[4] + 24 * (inf >> 32))
                        z = S[y[6]][4] + a
                        self.rel[o] = d[z:d.index(0, z)].decode()
        self.hdr = next(p[3] for p in P if p[0] == 0x6474e550)
        need(self.read(self.hdr, 4) == b'\x01\x1b\x03\x3b', 'eh_frame_hdr encoding')
        cnt, = struct.unpack('<I', self.read(self.hdr + 8, 4))
        t = struct.unpack('<%di' % (2 * cnt), self.read(self.hdr + 12, 8 * cnt))
        self.fde = {self.hdr + a: self.hdr + b for a, b in zip(t[::2], t[1::2])}

    def read(self, a, n):
        for va, fs, off in self.seg:
            if va <= a and a + n <= va + fs:
                return self.d[off + a - va:off + a - va + n]
        need(False, 'unmapped', hex(a))

    def object(self, a, want):
        """The same reading of a node constant as Obj.object."""
        if want['kind'] == 'vtable':
            return dict(kind='vtable', size=struct.unpack('<Q', self.read(a + 8, 8))[0], align=struct.unpack('<Q', self.read(a + 16, 8))[0])
        p = self.rel.get(a)
        need(isinstance(p, int), hex(a), 'is not a relocated', want['kind'])
        n, line, col = struct.unpack('<QII', self.read(a + 8, 16))
        need(n < 1 << 16, hex(a), 'length')
        t = self.read(p, n).decode('utf-8', 'replace')
        return dict(kind='location', file=t.rstrip('\0'), line=line, column=col) if want['kind'] == 'location' else dict(kind='text', text=t)

    def extent(self, va):
        at = self.fde[va]
        return struct.unpack('<I', self.read(at + 12, 4))[0]

    def func(self, va, lsda_len):
        need(va in self.fde, hex(va), 'is not an FDE start')
        at = self.fde[va]
        n, cie = struct.unpack('<II', self.read(at, 8))
        base = at + 4 - cie
        sec = self.read(base, at + 4 + n - base)
        pc, size = struct.unpack_from('<iI', sec, at - base + 8)
        need(at + 8 + pc == va, 'pc', hex(va))
        prog, a, al, aug = fde_parts(sec, at - base)
        table = b''
        if al:
            v, = struct.unpack_from('<i', sec, a)
            table = self.read(base + a + v, lsda_len) if v else b''
        return self.read(va, size), prog, table, aug


def tls_fields(body, src, rel):
    """Name the psABI relaxation of each thread-local field from the node bytes; byte_progress.compare then checks it."""
    for r in rel:
        o = r['offset']
        if r['kind'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
        elif r['kind'] == 19:
            r['relaxation'] = 'tlsgd-gd-ie' if body[o + 5:o + 8] == b'\x48\x03\x05' else 'tlsgd-gd-le'
        elif r['kind'] == 23:
            r['tls_offset'] = struct.unpack_from('<i', body, o)[0] - r['addend']


def tls_offset(node, va, body, r, by):
    """The thread-pointer offset a relaxed field reaches."""
    o = r['offset']
    if r['kind'] == 23:
        return r['tls_offset']
    if r['kind'] == 22:
        return struct.unpack_from('<i', body, o)[0]
    v, = struct.unpack_from('<i', body, o + 8)
    if r['relaxation'] == 'tlsgd-gd-le':
        return v
    return struct.unpack('<q', node.read(va + o + 12 + v, 8))[0]


def same_object(a, b):
    """Built constant a against node constant b; first-party panic locations are only required to be first-party."""
    if a['kind'] != 'location':
        return a == b
    x, y = library(a['file']), library(b['file'])
    if not x or not y:
        return x == y
    # the node keeps its patched crates in z_vendor/<crate>, a path without a version
    return (x[0], x[2], a['line'], a['column']) == (y[0], y[2], b['line'], b['column']) and (x[1] == y[1] or '' in (x[1], y[1]))


def bindings(case):
    return {**DOC.get('bindings', {}), **case.get('bindings', {})}


def bound(case, symbol):
    """(node addresses a symbol may have, the pattern if it is bound to several local copies).
    A function that each codegen unit keeps for itself has several bodies whose names differ only in the `.llvm.N` suffix, in the build and in the node.
    Such a pattern lists the node's copies: every copy of the build must be one of them, and no two copies the same one."""
    hit = {p: a for p, a in bindings(case).items() if re.search(p, symbol)}
    return sorted({x for a in hit.values() for x in (a if isinstance(a, list) else [a])}), next((p for p, a in hit.items() if isinstance(a, list)), None)


def resolve(node, va, body, r):
    """(destination, slot) of an ordinary field."""
    v, = struct.unpack_from('<i', body, r['offset'])
    d = va + r['offset'] + v - (-4 if r.get('place') else r['addend'])
    if r['kind'] in (9, 41, 42):
        need(d in node.rel, hex(va), 'field', r['offset'], 'is not a relocated slot', hex(d))
        return node.rel[d], d
    return d, None


def compare(node, case, f, loose=False):
    """loose: collect unbound symbols and binding conflicts in r['open'] instead of rejecting (hlm uses it while matching)."""
    va = int(case['address'], 16)
    body, cfi, lsda, aug = node.func(va, len(f['lsda']))
    need(len(body) == len(f['body']), case['address'], 'length', len(body), len(f['body']))
    rel = [dict(r) for r in f['rel']]
    need(all(r['kind'] in KINDS for r in rel), case['address'], 'relocation kind', sorted({r['kind'] for r in rel}))
    tls_fields(body, f['body'], rel)
    try:
        cmp = fixed_compare(f['body'], body, rel)
    except ValueError as e:
        need(False, case['address'], e)
    need(cmp['relocation_qualified'], case['address'], len(cmp['non_relocation_difference_offsets']), 'fixed bytes differ, first at',
         [hex(x) for x in cmp['non_relocation_difference_offsets'][:8]])
    need((cfi, aug) == (f['cfi'], f['augmentation']), case['address'], 'unwind program')
    need(lsda == f['lsda'], case['address'], 'exception table')
    fields, seen, owner, todo, by = [], {}, {}, [], {r['offset']: r for r in rel}
    for r in rel:
        e = {k: r[k] for k in ('offset', 'kind', 'addend', 'symbol', 'place', 'relaxation', 'tls_offset') if k in r}
        paired = by.get(r['offset'] - 8)
        if r['kind'] in (19, 22, 23):
            e['target'] = t = 'tls:%d' % tls_offset(node, va, body, r, by)
        elif paired and paired['kind'] == 19:
            e['target'] = t = 'relaxed'
            fields.append(e)
            continue
        else:
            d, slot = resolve(node, va, body, r)
            e['target'] = t = d if isinstance(d, str) else hex(d)
            if slot:
                e['slot'] = hex(slot)
        # an unnamed constant with pointers has a section of its own: a field that reads its middle is bound by the constant's start
        if r.get('place') and r['addend'] != -4 and not e.get('slot') and r['symbol'].startswith('.data.rel.ro..Lanon.'):
            e['start'] = t = hex(d - r['addend'] - 4)
        # local read-only data is numbered per codegen unit and is compared by content below
        want, copies = ([], None) if {'data', 'table', 'object'} & set(r) else bound(case, r['symbol'])
        if 'data' in r:
            c = bytes.fromhex(r['data'])
            need(slot is None and node.read(d, len(c)) == c, case['address'], 'constant', t)
            e['data'] = r['data']
        elif 'table' in r:
            need(slot is None, case['address'], 'jump table slot')
            for i, o in enumerate(r['table']):
                need(d + struct.unpack('<i', node.read(d + 4 * i, 4))[0] == va + o, case['address'], 'jump table', t, 'entry', i)
            e['table'] = r['table']
        elif 'object' in r:
            x = node.object(d, r['object'])
            need(same_object(r['object'], x), case['address'], 'constant', t, r['object'], x)
            e['object'] = r['object']
            if x != r['object']:
                e['node_object'] = x
        elif want != [t] and not (copies and t in want and owner.setdefault((copies, t), r['symbol']) == r['symbol']):
            need(loose, case['address'], 'unbound' if not want else 'binding', r['symbol'], want, t)
            todo.append((r['symbol'], want, t))
        # one compiler symbol is one address; .rodata/.data section symbols name a section, not an object
        if 'data' not in r and 'table' not in r and not r['symbol'].startswith('.'):
            key = (r['symbol'], r['addend'] if r['kind'] in (2, 23) and 'place' not in r else 0)
            if seen.setdefault(key, t) != t:
                need(loose, case['address'], r['symbol'], 'has two addresses', seen[key], t)
                todo.append((r['symbol'], [seen[key]], t))
        fields.append(e)
    out = dict(address=case['address'], end=hex(va + len(body)), label=case['label'], symbol=case['symbol'],
               component=case['component'], bytes=len(body), raw_equal=cmp['raw_equal_bytes'], fields=fields,
               cfi=f['cfi'].hex(), lsda=f['lsda'].hex(), augmentation=f['augmentation'],
               target_body_sha256=sha(body), body_sha256=sha(f['body']))
    if case.get('dependency'):
        out['dependency'] = case['dependency']
    if loose:
        out['open'] = todo
    return out


def builds():
    """The build variants of this packet: name -> {manifest, package, target, cargo, units, all_units, flags}. A case names its variant with "build"."""
    return DOC.get('builds') or {'main': DOC.get('build', {})}


def rebuild(name, target_root=None):
    """Compile one variant for its release profile and return {symbol: [function, ..]} of every object of the final link."""
    b = builds()[name]
    manifest = HERE / b.get('manifest', 'harness/Cargo.toml')
    t = Path(target_root or os.environ.get('HLM_TARGET', ROOT / 'work/hlm-target')) / HERE.name / name
    import tomllib
    toml = tomllib.loads(manifest.read_text())
    need(b.get('package') or 'package' in toml, 'the harness manifest is a workspace: name the final crate as "package" in the build entry of cases.json')
    pkg = b.get('package') or toml['package']['name']
    stem = (b.get('target') or pkg).replace('-', '_')
    # Only the final crate keeps its temporary files, and this directory serves one build only, so every .rcgu.o in it is an object of the
    # final link.  The crate name cannot be relied on: rustc replaces a file name over 143 characters by a hash and the end of the name.
    def files(*patterns):
        return sorted({x for d in ('deps', 'examples') for q in patterns for x in glob.glob(str(t / f'release/{d}/{q}'))})
    def clean():
        for x in files('*.rcgu.*', f'{stem}-*', f'{stem}.*'):
            if os.path.isfile(x):
                os.remove(x)
        for x in glob.glob(str(t / 'release/deps/rustc??????')):  # -Csave-temps keeps a copy of the static libraries in each
            shutil.rmtree(x, ignore_errors=True)
    clean()
    env = dict(os.environ, CARGO_INCREMENTAL='0')
    if b.get('all_units'):  # the unit count of every crate; "units" sets it for the harness package alone
        env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(b['all_units'])
    own = [f"-Ccodegen-units={b['units']}"] if b.get('units') else []
    r = subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--manifest-path', str(manifest),
                        '--target-dir', str(t), '-p', pkg, '-j4', *b.get('cargo', []), '--', '-Csave-temps',
                        '-Csymbol-mangling-version=v0', '-Clinker=true', *own, *b.get('flags', [])], capture_output=True, text=True, env=env, cwd=manifest.parent)
    if r.returncode:
        at = r.stderr.find('\nerror')
        raise SystemExit('REJECT build failed\n' + r.stderr[max(at, 0):][:6000])
    out, data, objects = {}, {}, {}
    for o in files('*.rcgu.o'):
        obj = Obj(o)
        for nm, f in obj.funcs():
            out.setdefault(nm, []).append(f)
        for nm, _, ndx, val, size in obj.syms:
            if nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith('.rodata'):
                data[nm] = obj.data(ndx)[val:val + size].hex()
            elif nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith('.data.rel.ro'):
                objects[nm] = obj.object(ndx, val, size)
    # constants that another codegen unit of the probe defines
    for r in (r for l in out.values() for f in l for r in f['rel']):
        if r['symbol'] in data and r['kind'] == 2 and r['addend'] == -4 and 'table' not in r:
            r.setdefault('data', data[r['symbol']])
        if objects.get(r['symbol']) and r['addend'] == -4:
            r.setdefault('object', objects[r['symbol']])
    if os.environ.get('HLM_CLEAN'):  # hlm search: hundreds of builds, 50 to 200 MB each
        clean()
    return out


def basis(node, built, symbol, t):
    """How far the identity of a referenced address is shown: by an equal compiled body, or only by its place in the caller."""
    if not t.startswith('0x'):
        return 'import'
    if int(t, 16) not in node.fde:
        return 'static or table'
    n, out = node.extent(int(t, 16)), []
    for f in built.get(symbol, []):
        if len(f['body']) != n:
            out.append('different body: %d bytes built, %d in the node' % (len(f['body']), n))
            continue
        rel = [dict(r) for r in f['rel']]
        body = node.read(int(t, 16), n)
        try:
            tls_fields(body, f['body'], rel)
            cmp = fixed_compare(f['body'], body, rel)
        except (ValueError, struct.error, IndexError):
            continue
        k = len(cmp['non_relocation_difference_offsets'])
        out.append('equal body' if not k else 'same length, %d fixed bytes differ' % k)
    return 'equal body' if 'equal body' in out else out[0] if out else 'not compiled by this harness'


def load():
    rec, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'bodies.bin').read_bytes()
    out = []
    for m in rec['models']:
        body = blob[m['source_offset']:m['source_offset'] + m['bytes']]
        need(sha(body) == m['body_sha256'], m['address'], 'stored body')
        out.append(dict(body=body, rel=copy.deepcopy(m['fields']), cfi=bytes.fromhex(m['cfi']),
                        lsda=bytes.fromhex(m['lsda']), augmentation=m['augmentation']))
    need(len(blob) == sum(m['bytes'] for m in rec['models']), 'bodies length')
    return rec, out


def replay(node, rec, fs):
    need(len(DOC['cases']) == len(rec['models']), 'case count')
    where = {}
    for c, m, f in zip(DOC['cases'], rec['models'], fs):
        r = compare(node, c, f)
        need(all(m[k] == v for k, v in r.items()), c['address'], 'record')
        need(where.setdefault(c['address'], c) is c, c['address'], 'listed twice')


def controls(node):
    n = skipped = 0
    for name in ('opcode', 'field', 'binding', 'lsda', 'cfi', 'constant', 'table', 'object', 'short'):
        for i in range(len(DOC['cases'])):
            rec, fs = load()
            f = fs[i]
            hit = {k for r in f['rel'] for k in range(r['offset'] - (12 if r['kind'] in (19, 22, 23) else 0), r['offset'] + 4)}
            free = [k for k in range(len(f['body'])) if k not in hit]
            if name == 'opcode':
                k = free[len(free) // 2]
                f['body'] = f['body'][:k] + bytes([f['body'][k] ^ 1]) + f['body'][k + 1:]
            elif name == 'field':
                k = next((k for k, r in enumerate(f['rel']) if r['kind'] in (2, 4, 9, 41, 42) and f['body'][r['offset']:r['offset'] + 4]
                          != node.read(int(rec['models'][i]['address'], 16) + r['offset'], 4)), None)
                if k is None:
                    skipped += 1
                    continue
                del f['rel'][k]
            elif name == 'binding':
                named = [r for r in f['rel'] if not {'data', 'table', 'object'} & set(r) and r['kind'] in (2, 4, 9, 41, 42)]
                a = named[0] if named else None
                same = bound(DOC['cases'][i], a['symbol'])[1] if a else None  # exchanging two copies of one function is no error
                b = next((r for r in named if r['symbol'] != a['symbol'] and r['target'] != a['target'] and not (same and re.search(same, r['symbol']))), None) if a else None
                if b is None:
                    skipped += 1
                    continue
                a['symbol'], b['symbol'] = b['symbol'], a['symbol']
            elif name == 'lsda' and f['lsda']:
                f['lsda'] = f['lsda'][:-1] + bytes([f['lsda'][-1] ^ 1])
            elif name == 'cfi' and f['cfi']:
                f['cfi'] = f['cfi'][:-1] + bytes([f['cfi'][-1] ^ 1])
            elif name == 'constant' and any('data' in r for r in f['rel']):
                r = next(r for r in f['rel'] if 'data' in r)
                r['data'] = ('01' if r['data'][:2] == '00' else '00') + r['data'][2:]
            elif name == 'table' and any('table' in r for r in f['rel']):
                r = next(r for r in f['rel'] if 'table' in r)
                r['table'] = [r['table'][0] + 1] + r['table'][1:]
            elif name == 'object' and any('object' in r and (r['object']['kind'] != 'location' or library(r['object']['file'])) for r in f['rel']):
                r = next(r for r in f['rel'] if 'object' in r and (r['object']['kind'] != 'location' or library(r['object']['file'])))
                r['object'] = {k: v + 1 if k in ('line', 'size') else v + 'x' if k == 'text' else v for k, v in r['object'].items()}
            elif name == 'short':
                f['body'] = f['body'][:-1]
            else:
                skipped += 1
                continue
            try:
                compare(node, DOC['cases'][i], f)
            except SystemExit:
                n += 1
            else:
                raise SystemExit('control accepted: %s %s' % (name, DOC['cases'][i]['address']))
    print('controls rejected:', n, 'not applicable:', skipped)


def pick(built, c):
    hits = {f['body']: f for nm, l in built.items() if re.search(c['symbol'], nm) for f in l}
    if len(hits) > 1:  # several compiled copies: the case is the one with the node's length
        want = int(c['bytes'])
        hits = {b: f for b, f in hits.items() if len(b) == want}
    if len(hits) > 1:  # several instances of one generic have that length: the case is the one that equals the node
        node = Node()

        def fits(f):
            try:
                compare(node, c, f, loose=True)
                return True
            except SystemExit:
                return False
        hits = {b: f for b, f in hits.items() if fits(f)}
    need(len(hits) == 1, c['symbol'], len(hits), 'different bodies')
    return next(iter(hits.values()))


EXPECTED_CASES_EXACT = {'builds': {'checked': {'manifest': 'harness/Cargo.toml', 'units': 5, 'flags': ['--cfg=c3', '--cfg=c9', '--cfg=g2', '--cfg=q4', '--cfg=q5', '--cfg=q6', '--cfg=q7', '--cfg=f0', '--cfg=f1', '--cfg=f5']}, 'named': {'manifest': 'harness/Cargo.toml', 'units': 4, 'flags': ['--cfg=q3', '--cfg=q4', '--cfg=q5', '--cfg=f0', '--cfg=f3', '--cfg=f5']}, 'oracle': {'manifest': 'harness/Cargo.toml', 'units': 4, 'flags': ['--cfg=c9', '--cfg=q2', '--cfg=q4', '--cfg=q5', '--cfg=q6', '--cfg=f0', '--cfg=f3']}}, 'auto_readme': {'title': 'Row collectors over consuming B-tree and ring iterators, ten instances', 'issues': '#3906, #11390', 'notes': "Ten instances of `Vec::from_iter` (alloc of rustc 1.95.0) that hybrid maps use when a tree goes back to a ring or a ring becomes a tree.\n\nObserved in the node code\n\n- Tree iterator, two copies of 72 bytes on the stack, `dying_next` in a loop. A row ends the loop early when its value is the `None` pattern: tag 2 for the 72-byte\n  values of 0x3db01e0 and 0x237ddd0, tag 3 for the 184-byte value of 0x237a1c0, (1 << 63) + 1 for the 160-byte value of 0x2383a90, 1 << 63 for 0x2361a00, 0x5b908b0 and 0x5b9ed90.\n- Row sizes: 0x50 (0x3db01e0), 0x88 (0x237ddd0 and 0x2361a00), 0xd0 (0x237a1c0), 0xa8 (0x2383a90), 0x20 (0x5b908b0, 0x5b9ed90). In the leaves of 0x2361a00 the 112-byte values stand at +0\n  and the 24-byte keys at +0x4d8; the cleanup 0x2483a80 frees the key first, then a vector of 0x90-byte rows with a string at +0x20.\n- 0x235adf0 takes an owned iterator of a (u64, bool) map (tag 2 = ring) through the checked step 0x2707850, starts with room for four rows and grows by one.\n- Ring iterator: 0x3dcda40 copies 0x38-byte rows and frees one string in each row left over, 0x3dcfb50 copies 0x48-byte rows and drops the rest through 0x4532720.\n- The callers are L1Map functions (0x2dc9ca0, 0x3cdba10, 0x3ceb5a0, 0x2db8950, 0x2dbc240, 0x2cfa800, 0x4dc2420, 0x2cfda80) and `BTreeMap::from_iter` (0x3889fa0, 0x38933f0).\n\nWhat decided the match: the types were clear from the main path; matched relatives of other row types differ only in the landing pads. There the first pad (allocation or first\nstep fails) holds the inlined cleanup of the source iterator in 0x237a1c0, 0x237ddd0, 0x2383a90 and 0x235adf0, and a call in the others. That depends on which other users of\nthe same cleanup share its codegen unit.\n\nInferred: all names and field types. The types are stand-ins with the size, the free tag and the kind of cleanup that the code shows. A destructor that the node calls is\nmodelled as an `inline(never)` function that may unwind.\n\nBuild devices: three builds of one crate with 4 or 5 codegen units; extra users of the checked iterator (`c3`, `c9`), of the ring iterator (`q2` to `q7`), of a slice filter (`g2`) and\nfiller functions (`f0`, `f1`, `f3`, `f5`) behind `--cfg` names, found by a search over such sets and unit counts; the global allocator in a crate of its own. They say nothing about\nthe node's own calls. The harness also compiles a collector of 96-byte ring rows (`Stakes`), a near miss of the open function 0x236f6f0; it is not registered."}, 'bindings': {'^_RNvXNtNtCs[0-9A-Za-z]+_4core4iter8adaptersINtB2_12GenericShuntINtNtB2_3map3MapNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4flag4RowsNCNvB1f_7checked0EINtNtB6_6result6ResultNtNtB6_7convert10InfallibleNtB1f_5ErrorEENtNtNtB4_6traits8iterator8Iterator4nextB1h_(\\.llvm\\.\\d+)?$': '0x2707850', '^_rjem_sdallocx(\\.llvm\\.\\d+)?$': '0x635de30', '^_rjem_malloc(\\.llvm\\.\\d+)?$': '0x6355830', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterybE10dying_nextCs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x24441a0', '^_RNvNtCs[0-9A-Za-z]+_5alloc7raw_vec12handle_error(\\.llvm\\.\\d+)?$': '0x141e264', '^_RNvNtCs[0-9A-Za-z]+_4core9panicking16panic_in_cleanup(\\.llvm\\.\\d+)?$': '0x1680cab', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtNtB4_4iter8adapters12GenericShuntINtNtBJ_3map3MapNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4flag4RowsNCNvB1A_7checked0EINtNtB4_6result6ResultNtNtB4_7convert10InfallibleNtB1A_5ErrorEEEB1C_(\\.llvm\\.\\d+)?$': '0x2308ef0', '^_Unwind_Resume(\\.llvm\\.\\d+)?$': '0x63f0a50', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterNtNtBb_6string6StringNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4item3ValE10dying_nextB1w_(\\.llvm\\.\\d+)?$': '0x2446210', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterNtNtBb_6string6StringNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4item3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1w_(\\.llvm\\.\\d+)?$': '0x2483a80', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTNtNtBL_6string6StringNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4item3ValEEEB1D_(\\.llvm\\.\\d+)?$': '0x23009a0', '^memcpy(\\.llvm\\.\\d+)?$': 'memcpy', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterAhj14_NtNtCs[0-9A-Za-z]+_19consuming_tree_pads5vault3ValE10dying_nextB1h_(\\.llvm\\.\\d+)?$': '0x244e320', '^_RNvXs_NtCs[0-9A-Za-z]+_19consuming_tree_pads5vaultNtB4_3ValNtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4drop(\\.llvm\\.\\d+)?$': '0x2436c90', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterAhj14_NtNtCs[0-9A-Za-z]+_19consuming_tree_pads5vault3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1h_(\\.llvm\\.\\d+)?$': '0x2480d40', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtBP_8IntoIterpppENtNtNtB4_3ops4drop4Drop4drop9DropGuardAhj14_NtNtCs[0-9A-Za-z]+_19consuming_tree_pads5vault3ValNtNtBV_5alloc6GlobalEEB2H_(\\.llvm\\.\\d+)?$': '0x2432130', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTAhj14_NtNtCs[0-9A-Za-z]+_19consuming_tree_pads5vault3ValEEEB1o_(\\.llvm\\.\\d+)?$': '0x2314a60', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5event3KeyNtB19_3ValE10dying_nextB1b_(\\.llvm\\.\\d+)?$': '0x244abd0', '^_RNvXs_NtCs[0-9A-Za-z]+_19consuming_tree_pads5eventNtB4_3ValNtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4drop(\\.llvm\\.\\d+)?$': '0x2430f50', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIterNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5event3KeyNtB19_3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1b_(\\.llvm\\.\\d+)?$': '0x24833b0', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtBP_8IntoIterpppENtNtNtB4_3ops4drop4Drop4drop9DropGuardNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5event3KeyNtB2z_3ValNtNtBV_5alloc6GlobalEEB2B_(\\.llvm\\.\\d+)?$': '0x2436610', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5event3KeyNtB1g_3ValEEEB1i_(\\.llvm\\.\\d+)?$': '0x23072e0', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIteryNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4maps3ValE10dying_nextB1c_(\\.llvm\\.\\d+)?$': '0x244f1e0', '^_RNvXs_NtCs[0-9A-Za-z]+_19consuming_tree_pads4mapsNtB4_3ValNtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4drop(\\.llvm\\.\\d+)?$': '0x2437a70', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIteryNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4maps3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1c_(\\.llvm\\.\\d+)?$': '0x24831d0', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtBP_8IntoIterpppENtNtNtB4_3ops4drop4Drop4drop9DropGuardyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4maps3ValNtNtBV_5alloc6GlobalEEB2C_(\\.llvm\\.\\d+)?$': '0x2432710', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4maps3ValEEEB1j_(\\.llvm\\.\\d+)?$': '0x22f9590', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIteryNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4hist3ValE10dying_nextB1c_(\\.llvm\\.\\d+)?$': '0x3906cb0', '^_RNvXs_NtCs[0-9A-Za-z]+_19consuming_tree_pads4histNtB4_3ValNtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4drop(\\.llvm\\.\\d+)?$': '0x38fc920', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoIteryNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4hist3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1c_(\\.llvm\\.\\d+)?$': '0x393dba0', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtBP_8IntoIterpppENtNtNtB4_3ops4drop4Drop4drop9DropGuardyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4hist3ValNtNtBV_5alloc6GlobalEEB2C_(\\.llvm\\.\\d+)?$': '0x38f42c0', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4hist3ValEEEB1j_(\\.llvm\\.\\d+)?$': '0x3d85600', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtNtNtCs[0-9A-Za-z]+_5alloc11collections9vec_deque9into_iter8IntoIterTNtNtBP_6string6StringAyj4_EEECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x3d88420', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeSTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4ring6OracleEEBN_(\\.llvm\\.\\d+)?$': '0x4532720', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4ring6OracleEEEB1j_(\\.llvm\\.\\d+)?$': '0x3d8c280', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtNtNtCs[0-9A-Za-z]+_5alloc11collections9vec_deque9into_iter8IntoIterTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4ring6OracleEEEB1V_(\\.llvm\\.\\d+)?$': '0x3d8cda0', '^_RNvMsz_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoItermNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5price3ValE10dying_nextB1c_(\\.llvm\\.\\d+)?$': '0x51dcbd0', '^_RNvXsy_NtNtNtCs[0-9A-Za-z]+_5alloc11collections5btree3mapINtB5_8IntoItermNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5price3ValENtNtNtCs[0-9A-Za-z]+_4core3ops4drop4Drop4dropB1c_(\\.llvm\\.\\d+)?$': '0x5252da0', '^_RINvNtCs[0-9A-Za-z]+_4core3ptr13drop_in_placeINtNtCs[0-9A-Za-z]+_5alloc3vec3VecTmNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5price3ValEEEB1j_(\\.llvm\\.\\d+)?$': '0x5b128a0'}, 'cases': [{'address': '0x235adf0', 'build': 'checked', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTybEEINtB2_12SpecFromIterBU_INtNtNtCs[0-9A-Za-z]+_4core4iter8adapters12GenericShuntINtNtB1p_3map3MapNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4flag4RowsNCNvB2x_7checked0EINtNtB1t_6result6ResultNtNtB1t_7convert10InfallibleNtB2x_5ErrorEEE9from_iterB2z_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter over checked (u64, bool) rows of an owned L1Map iterator', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x231e050'}}, {'address': '0x2361a00', 'build': 'checked', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTNtNtB6_6string6StringNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4item3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoIterBV_B1g_EE9from_iterB1k_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): string key, 112-byte value with a vector of 144-byte rows', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x231e050'}}, {'address': '0x237a1c0', 'build': 'checked', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTAhj14_NtNtCs[0-9A-Za-z]+_19consuming_tree_pads5vault3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoIterBV_B11_EE9from_iterB15_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 20-byte key, 184-byte value', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x231e050'}}, {'address': '0x237ddd0', 'build': 'checked', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5event3KeyNtBX_3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoIterBV_B1I_EE9from_iterBZ_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 64-byte key, 72-byte value', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x231e050'}}, {'address': '0x2383a90', 'build': 'checked', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4maps3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoIteryBW_EE9from_iterB10_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 8-byte key, 160-byte value', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x231e050'}}, {'address': '0x3db01e0', 'build': 'oracle', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4hist3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoIteryBW_EE9from_iterB10_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 8-byte key, 72-byte value', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x43bd910'}}, {'address': '0x3dcda40', 'build': 'named', 'symbol': '^_RNvXs_NtNtCs[0-9A-Za-z]+_5alloc3vec21spec_from_iter_nestedINtB6_3VecTNtNtB8_6string6StringAyj4_EEINtB4_18SpecFromIterNestedB13_INtNtNtNtB8_11collections9vec_deque9into_iter8IntoIterB13_EE9from_iterCs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(vec_deque::IntoIter): 56-byte rows that own a string', 'dependency': 'rust-alloc'}, {'address': '0x3dcfb50', 'build': 'oracle', 'symbol': '^_RNvXs_NtNtCs[0-9A-Za-z]+_5alloc3vec21spec_from_iter_nestedINtB6_3VecTyNtNtCs[0-9A-Za-z]+_19consuming_tree_pads4ring6OracleEEINtB4_18SpecFromIterNestedB13_INtNtNtNtB8_11collections9vec_deque9into_iter8IntoIterB13_EE9from_iterB19_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(vec_deque::IntoIter): 72-byte rows with a hybrid map', 'dependency': 'rust-alloc'}, {'address': '0x5b908b0', 'build': 'oracle', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTmNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5price3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoItermBW_EE9from_iterB10_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 4-byte key, vector of 16-byte elements', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x5963a10'}}, {'address': '0x5b9ed90', 'build': 'oracle', 'symbol': '^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec14spec_from_iterINtB4_3VecTmNtNtCs[0-9A-Za-z]+_19consuming_tree_pads5price3ValEEINtB2_12SpecFromIterBU_INtNtNtNtB6_11collections5btree3map8IntoItermBW_EE9from_iterB10_(\\.llvm\\.\\d+)?$', 'component': 'foundation', 'label': 'Vec::from_iter(btree_map::IntoIter): 4-byte key, vector of 16-byte elements (second copy)', 'dependency': 'rust-alloc', 'bindings': {'^_RINvNvMs2_NtCs[0-9A-Za-z]+_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6GlobalECs[0-9A-Za-z]+_19consuming_tree_pads(\\.llvm\\.\\d+)?$': '0x5963a10'}}]}

def cases_exact_mismatch(value):
    return None if value == EXPECTED_CASES_EXACT else 'cases.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if cases_exact_mismatch(__import__('json').loads((_packet / 'cases.json').read_text())):
        raise SystemExit('cases.json exact mismatch')

def main():
    _exact_packet_check()
    node = Node()
    if '--rebuild' in sys.argv or '--write' in sys.argv:
        built = {n: rebuild(n) for n in sorted({c.get('build', next(iter(builds()))) for c in DOC['cases']})}
        models, blob, referents = [], b'', {}
        for c in DOC['cases']:
            b = built[c.get('build', next(iter(builds())))]
            f = pick(b, {**c, 'bytes': node.extent(int(c['address'], 16))})
            models.append(dict(compare(node, c, f), source_offset=len(blob)))
            blob += f['body']
            for e in models[-1]['fields']:
                if e['kind'] in (2, 4, 9, 41, 42) and not {'data', 'table', 'object'} & set(e) and e['target'] != 'relaxed':
                    referents[e['symbol'], e['target']] = basis(node, b, e['symbol'], e['target'])
        doc = json.dumps(dict(target_sha256=SHA, models=models, referents=[dict(symbol=a, target=t, basis=v) for (a, t), v in sorted(referents.items())]), indent=1) + '\n'
        if '--write' in sys.argv:
            (HERE / 'records.json').write_text(doc)
            (HERE / 'bodies.bin').write_bytes(blob)
        need(blob == (HERE / 'bodies.bin').read_bytes(), 'rebuilt bodies differ from bodies.bin')
        print('rebuilt', len(models), 'bodies equal to bodies.bin')
    rec, fs = load()
    replay(node, rec, fs)
    for m in rec['models']:
        print(m['address'], m['bytes'], 'bytes', m['raw_equal'], 'raw equal', len(m['fields']), 'fields', len(m['lsda']) // 2, 'lsda')
    print('verified', len(rec['models']), 'functions', sum(m['bytes'] for m in rec['models']), 'bytes')
    if '--controls' in sys.argv:
        controls(node)


if __name__ == '__main__':
    main()
