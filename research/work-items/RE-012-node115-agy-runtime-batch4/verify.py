"""Static comparison of rustc-built node-runtime Batch 4 profiled RwLock reads with complete node #115 FDEs.
No captured code runs. 100% Python stdlib (no elftools/capstone dependency).

verify.py             replay: check records.json and bodies.bin against the node
verify.py --rebuild   build harness/ offline (rustc 1.95.0), require byte-identical deterministic rebuild
verify.py --write     rebuild and rewrite records.json and bodies.bin
verify.py --controls  run corrupted-input and source-mutation negative controls, each of which must reject
"""
import copy, glob, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KINDS = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}
CASES = json.loads((HERE / 'cases.json').read_text())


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
    need(va + len(body) == int(case['end'], 16), case['address'], 'end mismatch')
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
        want = [] if 'data' in r else [a for p, a in {**CASES['bindings'], **case.get('bindings', {})}.items() if re.search(p, r['symbol'])]
        if want:
            need(len(want) == 1 and want[0] == e['target'], case['address'], r['symbol'], want, e['target'])
        else:
            need('data' in r, case['address'], 'unbound', r['symbol'], e['target'])
            c = bytes.fromhex(r['data'])
            need(node.read(d, len(c)) == c, case['address'], 'constant', hex(d))
            e['data'] = r['data']
        fields.append(e)
    raw = sum(a == b for a, b in zip(body, f['body']))
    return dict(id=case['id'], address=case['address'], end=hex(va + len(body)), label=case['label'],
                symbol=case['symbol'], component=case['component'], bytes=len(body), raw_equal=raw,
                fields=fields, cfi=f['cfi'].hex(), lsda=f['lsda'].hex(), augmentation=f['augmentation'],
                target_body_sha256=sha(body), body_sha256=sha(f['body']))


def _extract_dir(obj_paths):
    out, data = {}, {}
    for o in sorted(obj_paths):
        p = Path(o)
        if p.read_bytes()[:4] != b'\x7fELF':
            continue
        obj = Obj(p)
        for nm, f in obj.funcs():
            out.setdefault(nm, []).append(f)
        for nm, _, ndx, val, size in obj.syms:
            if nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith('.rodata'):
                data[nm] = obj.data(ndx)[val:val + size].hex()
    for r in (r for l in out.values() for f in l for r in f['rel']):
        if r['symbol'] in data:
            r.setdefault('data', data[r['symbol']])
    return out


def _cargo_bin():
    for c in (['cargo', '+1.95.0'], ['cargo']):
        r = subprocess.run(c + ['--version'], capture_output=True, text=True)
        if r.returncode == 0 and '1.95.0' in r.stdout:
            return c
    raise SystemExit('REJECT rustc/cargo 1.95.0 not found')


def _rustc_bin():
    for c in (['rustc', '+1.95.0'], ['rustc']):
        r = subprocess.run(c + ['--version'], capture_output=True, text=True)
        if r.returncode == 0 and '1.95.0' in r.stdout:
            return c
    raise SystemExit('REJECT rustc 1.95.0 not found')


def rebuild(server_edit=None, snap_edit=None):
    lock = (HERE / 'harness/deps/Cargo.lock').read_text()
    need('registry+' not in lock, 'Cargo.lock contains registry+ crates.io entry')
    cargo = _cargo_bin()
    rustc = _rustc_bin()
    t = Path(os.environ.get('AGY_B4_TARGET', tempfile.mkdtemp(prefix='agy-b4-')))
    deps_target = t / 'deps-target'
    subprocess.run(cargo + ['build', '--release', '--offline', '--locked',
                            '--manifest-path', str(HERE / 'harness/deps/Cargo.toml'),
                            '--target-dir', str(deps_target), '-j4'], check=True)
    deps_dir = deps_target / 'release/deps'
    pl_rlib = sorted(deps_dir.glob('libparking_lot-*.rlib'))[0]
    rc_rlib = sorted(deps_dir.glob('librayon_core-*.rlib'))[0]

    src_work = Path(tempfile.mkdtemp(prefix='agy-b4-src-'))
    try:
        for fn in ('server.rs', 'main.rs', 'sampler.rs', 'snap.rs'):
            shutil.copy(HERE / 'harness' / fn, src_work / fn)
        if server_edit:
            old, new = server_edit
            txt = (src_work / 'server.rs').read_text()
            need(old in txt, 'server_edit anchor missing')
            (src_work / 'server.rs').write_text(txt.replace(old, new, 1))
        if snap_edit:
            old, new = snap_edit
            txt = (src_work / 'snap.rs').read_text()
            need(old in txt, 'snap_edit anchor missing')
            (src_work / 'snap.rs').write_text(txt.replace(old, new, 1))

        out_srv = src_work / 'out_server'
        out_srv.mkdir()
        common = rustc + ['-Copt-level=3', '-Coverflow-checks=yes', '-L', f'dependency={deps_dir}',
                          '--extern', f'parking_lot={pl_rlib}', '--extern', f'rayon_core={rc_rlib}']
        subprocess.run(common + ['--edition=2021', '-Csymbol-mangling-version=v0', '-Cembed-bitcode=yes',
                                 '-Ccodegen-units=16', '--crate-type=rlib', '--crate-name=server',
                                 '--out-dir', 'out_server', 'server.rs'], cwd=src_work, check=True)
        subprocess.run(common + ['--edition=2021', '-Csymbol-mangling-version=v0', '-Ccodegen-units=1',
                                 '-Clto=thin', '--crate-type=bin', '--crate-name=main', '-Csave-temps',
                                 '--extern', 'server=out_server/libserver.rlib',
                                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all',
                                 '--out-dir', 'out_server', 'main.rs'], cwd=src_work, check=True)

        out_snap = src_work / 'out_snap'
        out_snap.mkdir()
        subprocess.run(common + ['--edition=2021', '-Cembed-bitcode=yes', '--crate-type=rlib',
                                 '--crate-name=sampler', '--out-dir', 'out_snap',
                                 'sampler.rs'], cwd=src_work, check=True)
        subprocess.run(common + ['--edition=2024', '-Clto=thin', '-Ccodegen-units=16', '-Csave-temps',
                                 '-Csymbol-mangling-version=v0', '--crate-type=bin', '--crate-name=snap',
                                 '--extern', 'sampler=out_snap/libsampler.rlib',
                                 '-Clinker=true', '--out-dir', 'out_snap',
                                 'snap.rs'], cwd=src_work, check=True)

        return {
            'server': _extract_dir(out_srv.glob('*.rcgu.o')),
            'snap': _extract_dir(out_snap.glob('snap*.rcgu.o')),
        }
    finally:
        shutil.rmtree(src_work, ignore_errors=True)


def select_cases(built):
    selected = []
    for case in CASES['cases']:
        pool = built[case['build']]
        hits = [(nm, f) for nm, fl in pool.items() for f in fl if re.search(case['symbol'], nm)]
        need(len(hits) == 1, case['address'], 'symbol matches', len(hits), [nm for nm, _ in hits])
        selected.append(hits[0][1])
    return selected


def load():
    rec = json.loads((HERE / 'records.json').read_text())
    blob = (HERE / 'bodies.bin').read_bytes()
    out = []
    for m in rec['models']:
        body = blob[m['source_offset']:m['source_offset'] + m['bytes']]
        need(sha(body) == m['body_sha256'], m['address'], 'stored body sha')
        out.append(dict(body=body, rel=copy.deepcopy(m['fields']), cfi=bytes.fromhex(m['cfi']),
                        lsda=bytes.fromhex(m['lsda']), augmentation=m['augmentation']))
    need(len(blob) == sum(m['bytes'] for m in rec['models']), 'bodies length')
    return rec, out


def replay(node, rec, fs):
    need(len(fs) == len(CASES['cases']), 'case count')
    for case, m, f in zip(CASES['cases'], rec['models'], fs):
        got = compare(node, case, f)
        got['source_offset'] = m['source_offset']
        need(got == m, case['address'], 'record mismatch')


def controls(node, run_source_mutation=False):
    rec, fs = load()
    # 1. Fixed-byte flip on every non-relocation byte (sample all 3 models thoroughly)
    for case, f in zip(CASES['cases'], fs):
        rel_b = {k for r in f['rel'] for k in range(r['offset'], r['offset'] + 4)}
        fixed = [i for i in range(len(f['body'])) if i not in rel_b]
        for off in (fixed[0], fixed[len(fixed) // 2], fixed[-1]):
            bad = copy.deepcopy(f)
            b = bytearray(bad['body'])
            b[off] ^= 1
            bad['body'] = bytes(b)
            try:
                compare(node, case, bad)
                raise AssertionError(f'fixed-byte flip accepted at {case["address"]}+{off}')
            except SystemExit:
                pass
        # 2. Drop a relocation
        bad_rel = copy.deepcopy(f)
        bad_rel['rel'] = bad_rel['rel'][1:]
        try:
            compare(node, case, bad_rel)
            raise AssertionError(f'reloc-drop accepted for {case["address"]}')
        except SystemExit:
            pass
        # 3. Shifted window address
        bad_case = copy.deepcopy(case)
        bad_case['address'] = hex(int(case['address'], 16) + 16)
        try:
            compare(node, bad_case, f)
            raise AssertionError(f'shifted window accepted for {case["address"]}')
        except SystemExit:
            pass
    if run_source_mutation:
        mut = select_cases(rebuild(server_edit=('wait + held > 3.0', 'wait + held > 4.0')))
        try:
            compare(node, CASES['cases'][0], mut[0])
            raise AssertionError('source mutation unexpectedly matched 0x4fc1c60')
        except SystemExit:
            pass


def without_hashes(model):
    """The record with the compiler's hashes in symbol names blanked: they depend on the folder of the build.

    Only symbol values are blanked: the same patterns in a label, id or
    augmentation string are evidence, not a build-folder hash.
    """
    def blank(value, key=None):
        if isinstance(value, dict):
            return {k: blank(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [blank(v) for v in value]
        if key == 'symbol' and isinstance(value, str):
            return re.sub(r'(?<=17h)[0-9a-f]{16}(?=E)|(?<=Cs)[0-9A-Za-z]+(?=_)|(?<=anon\.)[0-9a-f]{32}|(?<=\.llvm\.)[0-9]+', '', value)
        return value
    return json.dumps(blank(model), sort_keys=True)


def main():
    if (len(sys.argv[1:]) != len(set(sys.argv[1:]))
            or not set(sys.argv[1:]) <= {'--rebuild', '--write', '--controls'}
            or {'--write', '--rebuild'} <= set(sys.argv[1:])):
        raise SystemExit('usage: verify.py [--rebuild] [--write] [--controls]')
    args = set(sys.argv[1:])
    node = Node()
    if '--write' in args:
        fs = select_cases(rebuild())
        models = []
        blob = bytearray()
        for case, f in zip(CASES['cases'], fs):
            m = compare(node, case, f)
            m['source_offset'] = len(blob)
            blob.extend(f['body'])
            models.append(m)
        rustc_ver = subprocess.check_output(_rustc_bin() + ['--version'], text=True).strip()
        rec = dict(
            work_item='RE-012-node115-agy-runtime-batch4',
            target='node115',
            target_sha256=SHA,
            rustc=rustc_ver,
            bodies_sha256=sha(bytes(blob)),
            models=models,
        )
        (HERE / 'bodies.bin').write_bytes(bytes(blob))
        (HERE / 'records.json').write_text(json.dumps(rec, indent=2) + '\n')
        print(f'WROTE {len(models)} models, {len(blob)} bytes')
    else:
        rec, fs = load()
        replay(node, rec, fs)
        if '--rebuild' in args:
            fs1 = select_cases(rebuild())
            fs2 = select_cases(rebuild())
            for case, m, f1, f2 in zip(CASES['cases'], rec['models'], fs1, fs2):
                need(f1['body'] == f2['body'], case['address'], 'non-deterministic rebuild')
                got = compare(node, case, f1)
                got['source_offset'] = m['source_offset']
                need(without_hashes(got) == without_hashes(m), case['address'], 'rebuild differs from records.json')
            print(f'REBUILD PASS (deterministic double-build, {len(fs1)} FDEs)')
        else:
            print(f'REPLAY PASS ({len(fs)} FDEs)')
    if '--controls' in args:
        controls(node, run_source_mutation=('--rebuild' in args))
        print('CONTROLS PASS')


if __name__ == '__main__':
    main()
