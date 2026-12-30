"""Static comparison of rustc-built collection code with complete node #115 FDEs. No captured code runs.

verify.py                   check records.json, bodies.bin and the shard against the node
verify.py --self-test       the same, then corrupted inputs, each of which must be rejected
verify.py --rebuild         make every build of cases.json twice, each time with a new empty CARGO_HOME, and require the recorded bodies
verify.py --write           rebuild and rewrite records.json and bodies.bin; registry rows go to the ignored work folder

A case passes when the object body and the node FDE have equal length and are equal outside four-byte relocation
fields, every field resolves (S + A - P, through the relocated slot for GOT loads) to an address bound to its symbol,
every direct call or jump reaches an FDE start or the PLT, constants are equal by content, the unwind program is equal
and the exception table is byte-identical.
"""
import copy, hashlib, json, os, re, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
SHARD = ROOT / 'research/byte-windows/seven-node-runtime-01-1226.json'
REL = HERE.relative_to(ROOT).as_posix()
CASES = json.loads((HERE / 'cases.json').read_text())


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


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


def fde_parts(sec, at):
    """(program, augmentation data offset, augmentation length) of the FDE record at `at`."""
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
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', b, off + 64 * i) for i in range(n)]
        self.names = [self.s(self.sh[x][4] + s[0]) for s in self.sh]
        t = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        st = self.sh[self.sh[t][6]][4]
        self.syms = []
        for k in range(self.sh[t][5] // 24):
            a, info, _, ndx, val, size = struct.unpack_from('<IBBHQQ', b, self.sh[t][4] + 24 * k)
            self.syms.append((self.s(st + a), info & 15, ndx, val, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from('<QQq', b, s[4] + 24 * k)
                    self.rel.setdefault(s[7], []).append((o, inf & 0xffffffff, add, self.syms[inf >> 32]))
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
        return self.b[self.sh[i][4]:self.sh[i][4] + self.sh[i][5]]

    def funcs(self):
        lsda = sorted(l for _, l, _ in self.unwind.values() if l)
        for nm, ty, ndx, val, size in self.syms:
            if ty != 2 or not size or not 0 < ndx < len(self.sh):
                continue
            rel = []
            for o, k, add, sy in sorted(self.rel.get(ndx, []), key=lambda x: x[0]):
                if not val <= o < val + size:
                    continue
                d = dict(offset=o - val, kind=k, addend=add, symbol=sy[0] or self.names[sy[2]])
                if 0 < sy[2] < len(self.sh) and self.names[sy[2]].startswith('.rodata'):
                    at = sy[3] + (add + 4 if not sy[0] or sy[1] == 3 else 0)
                    # pooled constants carry no symbol size; their merge section gives the entry size
                    n = sy[4] or self.sh[sy[2]][9] or self.sh[sy[2]][5] - at
                    d['data'] = self.data(sy[2])[at:at + n].hex()
                rel.append(d)
            prog, ld, aug = self.unwind[ndx, val]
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
        names = S[struct.unpack_from('<H', d, 62)[0]][4]
        self.plt = next((x[3], x[3] + x[5]) for x in S if d[names + x[0]:names + x[0] + 5] == b'.plt\0')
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
            table = self.read(base + a + v, lsda_len)
        return self.read(va, size), prog, table, aug


def masked(body, rel):
    b = bytearray(body)
    for r in rel:
        b[r['offset']:r['offset'] + 4] = bytes(4)
    return bytes(b)


def compare(node, case, f):
    va = int(case['address'], 16)
    body, cfi, lsda, aug = node.func(va, len(f['lsda']))
    need(len(body) == len(f['body']), case['address'], 'length', len(body), len(f['body']))
    need(masked(body, f['rel']) == masked(f['body'], f['rel']), case['address'], 'fixed bytes differ')
    need((cfi, aug) == (f['cfi'], f['augmentation']), case['address'], 'unwind program')
    need(lsda == f['lsda'], case['address'], 'exception table')
    fields = []
    for r in f['rel']:
        need(r['kind'] in KINDS, r)
        v, = struct.unpack_from('<i', body, r['offset'])
        d = va + r['offset'] + v - r['addend']
        t = node.rel[d] if r['kind'] in (9, 41, 42) else d
        e = {k: r[k] for k in ('offset', 'kind', 'addend', 'symbol')}
        e.update(target=t if isinstance(t, str) else hex(t))
        if t != d:
            e['slot'] = hex(d)
        want = [a for p, a in {**CASES['bindings'], **case.get('bindings', {})}.items() if re.search(p, r['symbol'])]
        if want:
            need(len(want) == 1 and e['target'] in (want[0] if isinstance(want[0], list) else want), case['address'], r['symbol'], want, e['target'])
        else:
            need('data' in r, case['address'], 'unbound', r['symbol'], e['target'])
            c = bytes.fromhex(r['data'])
            need(node.read(d, len(c)) == c, case['address'], 'constant', hex(d))
            e['data'] = r['data']
        if r['kind'] == 4:
            need(d in node.fde or node.plt[0] <= d < node.plt[1], case['address'], 'call target', hex(d))
        fields.append(e)
    raw = sum(a == b for a, b in zip(body, f['body']))
    return dict(address=case['address'], end=hex(va + len(body)), label=case['label'], symbol=case['symbol'],
                component=case['component'], dependency=case.get('dependency'), build=case['build'], bytes=len(body), raw_equal=raw, fields=fields,
                cfi=f['cfi'].hex(), lsda=f['lsda'].hex(), augmentation=f['augmentation'],
                target_body_sha256=sha(body), body_sha256=sha(f['body']))


def build(job):
    """One clean build; {symbol: [functions]} of the compared library's post-ThinLTO objects."""
    spec = CASES['builds'][job[0]]
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as t:
        home = Path(t, 'home')
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_INCREMENTAL='0', RUSTFLAGS='-Csymbol-mangling-version=v0',
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(spec['units']))
        env['RUSTFLAGS'] = '-Csave-temps -Clinker=true ' + spec.get('rustflags', '')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--quiet', '-p', spec['library'], '-j2', '--manifest-path',
                        str(HERE / 'harness' / 'Cargo.toml'), '--target-dir', str(Path(t, 'target')), '--target', 'x86_64-unknown-linux-gnu'],
                       env=env, check=True)
        found = {}
        for o in sorted(Path(t, 'target/x86_64-unknown-linux-gnu/release/deps').glob('%s*.%s.*.o' % ((spec['library'].replace('-', '_'),) * 2))):
            for nm, f in Obj(o).funcs():
                found.setdefault(nm, []).append(f)
    return found


def rebuild():
    """{build: functions}; every build is made twice."""
    for lock in (HERE / 'harness').rglob('Cargo.lock'):
        need('registry+' not in lock.read_text(), 'registry dependency')
    (ROOT / 'work').mkdir(exist_ok=True)
    jobs = [(name, k) for name in CASES['builds'] for k in range(2)]
    with ThreadPoolExecutor(4) as pool:
        done = dict(zip(jobs, pool.map(build, jobs)))
    for name in CASES['builds']:
        need(done[name, 0] == done[name, 1], name, 'two clean builds differ')
    return {name: done[name, 0] for name in CASES['builds']}


def load():
    rec, blob = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104), (HERE / 'bodies.bin').read_bytes()
    out = []
    for m in rec['models']:
        body = blob[m['source_offset']:m['source_offset'] + m['bytes']]
        need(sha(body) == m['body_sha256'], m['address'], 'stored body')
        out.append(dict(body=body, rel=copy.deepcopy(m['fields']), cfi=bytes.fromhex(m['cfi']),
                        lsda=bytes.fromhex(m['lsda']), augmentation=m['augmentation']))
    need(len(blob) == sum(m['bytes'] for m in rec['models']), 'bodies length')
    return rec, out


def replay(node, rec, fs):
    need(len(CASES['cases']) == len(rec['models']), 'case count')
    for c, m, f in zip(CASES['cases'], rec['models'], fs):
        r = compare(node, c, f)
        need(all(m[k] == v for k, v in r.items()), c['address'], 'record')


def shard(rec):
    windows = []
    for i, m in enumerate(rec['models']):
        windows.append({
            'id': 's1226-node-runtime-01-' + m['address'][2:],
            'label': '%s (%s)' % (m['label'], m['address']),
            'component': m['component'], 'target': 'node115',
            **({'dependency': m['dependency']} if m['dependency'] else {}),
            'start': int(m['address'], 16), 'end': int(m['end'], 16), 'target_body_sha256': m['target_body_sha256'],
            'source': {'path': REL + '/bodies.bin', 'encoding': 'binary', 'offset': m['source_offset'],
                       'length': m['bytes'], 'body_sha256': m['body_sha256']},
            'source_kind': 'Independent Rust 1.95.0 rebuild, ThinLTO, %d codegen units' % CASES['builds'][m['build']]['units'],
            'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO function of equal length',
            'evidence': REL + '/records.json',
            'relocations': {'path': REL + '/records.json', 'pointer': ['models', i, 'fields']}})
    return windows


def controls(node):
    n = 0
    for name in ('opcode', 'field', 'binding', 'lsda', 'cfi', 'constant', 'short'):
        for i in range(len(CASES['cases'])):
            rec, fs = load()
            f = fs[i]
            free = [k for k in range(len(f['body'])) if not any(r['offset'] <= k < r['offset'] + 4 for r in f['rel'])]
            if name == 'opcode':
                k = free[len(free) // 2]
                f['body'] = f['body'][:k] + bytes([f['body'][k] ^ 1]) + f['body'][k + 1:]
            elif name == 'field':
                f['rel'] = f['rel'][:-1]
            elif name == 'binding':
                named = [r for r in f['rel'] if 'data' not in r]  # constants are compared by content, not by name
                a = named[0]
                b = next(r for r in named if r['symbol'] != a['symbol'])
                a['symbol'], b['symbol'] = b['symbol'], a['symbol']
            elif name == 'lsda':
                if not f['lsda']:
                    continue  # no exception table
                f['lsda'] = f['lsda'][:-1] + bytes([f['lsda'][-1] ^ 1])
            elif name == 'cfi':
                f['cfi'] = f['cfi'][:-1] + bytes([f['cfi'][-1] ^ 1])
            elif name == 'constant':
                r = next((r for r in f['rel'] if 'data' in r), None)
                if r is None:
                    continue  # no constant is referenced
                r['data'] = ('01' if r['data'][:2] == '00' else '00') + r['data'][2:]
            else:
                f['body'] = f['body'][:-1]
            try:
                compare(node, CASES['cases'][i], f)
            except SystemExit:
                n += 1
            else:
                raise SystemExit('control accepted: %s %d' % (name, i))
    print('controls rejected:', n)
    return n


def main():
    node = Node()
    if '--rebuild' in sys.argv or '--write' in sys.argv:
        built, models, blob = rebuild(), [], b''
        for c in CASES['cases']:
            size = len(node.func(int(c['address'], 16), 0)[0])  # the symbol names several instances; the length selects one
            hits = {f['body']: f for nm, l in built[c['build']].items() if re.search(c['symbol'], nm) for f in l if len(f['body']) == size}
            need(len(hits) == 1, c['symbol'], len(hits), 'bodies')
            f = next(iter(hits.values()))
            models.append(dict(compare(node, c, f), source_offset=len(blob)))
            blob += f['body']
        doc = json.dumps(dict(target_sha256=SHA, models=models), indent=1) + '\n'
        if '--write' in sys.argv:
            (HERE / 'records.json').write_text(doc)
            (HERE / 'bodies.bin').write_bytes(blob)
            (ROOT / 'work/node-runtime-1226-peers-rows.json').write_text(
                json.dumps({SHARD.relative_to(ROOT).as_posix(): shard(json.loads(doc))}, indent=1) + '\n')
        need(blob == (HERE / 'bodies.bin').read_bytes(), 'rebuilt bodies differ from bodies.bin')
        print('two clean offline builds agree;', len(models), 'bodies equal to bodies.bin')
    rec, fs = load()
    replay(node, rec, fs)
    if SHARD.exists():
        # a later packet may fill the relocation fields of a row and keep this one as prior_candidate
        rows = {w['id']: w.get('prior_candidate', w) for w in json.loads(SHARD.read_text())['windows']}
        for w in shard(rec):
            need(rows.get(w['id'], w) == w, 'shard row', w['id'])
    for m in rec['models']:
        print(m['address'], m['bytes'], 'bytes', m['raw_equal'], 'raw equal', len(m['fields']), 'fields', len(m['lsda']) // 2, 'lsda')
    print('verified', len(rec['models']), 'functions', sum(m['bytes'] for m in rec['models']), 'bytes')
    if '--self-test' in sys.argv:
        controls(node)


if __name__ == '__main__':
    main()
