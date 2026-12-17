"""Rebuild the HIP-3 serde harness and compare complete node #115 FDEs with every destination resolved."""
import hashlib, json, os, re, shlex, shutil, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp
from elf_index import sections
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
IMAGE = ROOT / 'artifacts/node/115/hl-node'
# cfg set, codegen units -> type -> FDEs. One source; only these two knobs vary.
NT = 'keyed,gm,newtype_call'
PLAN = [
    ('keyed', 6, {'Hip3State': '2bc03c0:729 449dfe0:729 549b670:729 449dbc0:1049', 'Hip3Limits': '549be00:926',
                  'Hip3Schema': '2bc17c0:1045 449ef90:1045 2bc1be0:597 449ea90:597 549cc40:597',
                  'DexMetadata': '2bc2700:1844 549d760:1844', 'DeployerFeeState': '44a1660:968',
                  'Hip3DeployAction': '2bc7610:2896 44a3da0:2896 54a20a0:2896 2bc8160:2280 54a17b0:2280'}),
    ('keyed', 3, {'Hip3State': '449d950:612', 'Hip3Limits': '2bc0db0:558 549c350:558', 'Hip3Schema': '2bc1520:664 449ecf0:664',
                  'DexMetadata': '2bc1e40:1111 549d300:1111', 'Hip3DeployAction': '44a4d60:785 54a2bf0:785'}),
    ('keyed', 8, {'AdmissionSets': '2bc3c30:938 44a0640:938 549e4c0:938'}),
    ('cap_const', 6, {'Hip3Limits': '2bc1190:910 449e700:910'}),
    ('cap_const', 3, {'Hip3Limits': '449e4e0:542'}),
    (NT, 6, {'Hip3State': '2bc0900:1062 549b950:1062', 'Hip3Schema': '549c580:1046', 'DeployerFeeState': '2bc4cf0:963 549f740:963'}),
    (NT, 3, {'Hip3State': '2bc06a0:601 549b410:601', 'Hip3Schema': '549c9a0:663', 'DeployerFeeState': '2bc47f0:590 549f4f0:590'}),
    ('keyed,grows,ss_main', 3, {'DexMetadata': '2bc22a0:1110'}),
    ('keyed,others,ss_main', 3, {'DexMetadata': '549cea0:1120'}),
]


def digest(b): return hashlib.sha256(b).hexdigest()


def stable(text):
    """Drop symbol hashes, which depend on the checkout path and not on the code."""
    return re.sub(r'\.llvm\.\d+', '', re.sub(r'17h[0-9a-f]{16}E', 'E', text))


def order(hit):
    """Sort key for equal candidates that does not depend on symbol hashes."""
    return stable(hit[0]), stable(json.dumps(hit[4])), hit[0]


class Obj:
    """The parts of a relocatable ELF needed to compare bodies and referenced data."""
    def __init__(self, d):
        self.d = d
        off, = struct.unpack_from('<Q', d, 40)
        es, n, _ = struct.unpack_from('<HHH', d, 58)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', d, off + i * es) for i in range(n)]
        st = next(s for s in self.sh if s[1] == 2)
        strs = d[self.sh[st[6]][4]:][:self.sh[st[6]][5]]
        self.sym = []
        for p in range(st[4], st[4] + st[5], 24):
            nm, info, _, sx, val, sz = struct.unpack_from('<IBBHQQ', d, p)
            self.sym.append((strs[nm:strs.index(b'\0', nm)].decode(), info & 15, sx, val, sz))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                self.rel[s[7]] = sorted((o, i & 0xffffffff, i >> 32, a) for o, i, a in struct.iter_unpack('<QQq', d[s[4]:s[4] + s[5]]))

    def data(self, sx):
        s = self.sh[sx]
        return self.d[s[4]:s[4] + s[5]]


def rustc_command(target):
    r = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-v', '--target-dir', target],
                       cwd=HERE / 'harness', env=dict(os.environ, RUSTFLAGS='-C save-temps'), capture_output=True, text=True)
    bp.require(r.returncode == 0, r.stderr[-3000:])
    line, = [x for x in r.stderr.splitlines() if 'Running' in x and '--crate-name dex_codec115' in x]
    c = shlex.split(line.strip()[len('Running `'):-1])
    while '=' in c[0]:
        c.pop(0)
    # Cargo hashes the checkout path into these; fixed values keep CGU order and symbols stable.
    return ['metadata=dex115' if x.startswith('metadata=') else 'extra-filename=' if x.startswith('extra-filename=') else x
            for x in c if not x.startswith('incremental=')]


def build(cmd, out, cfg, units):
    out.mkdir(parents=True)
    c = list(cmd)
    c[c.index('--out-dir') + 1] = str(out)
    c += ['-C', f'codegen-units={units}'] + [y for x in cfg.split(',') for y in ('--cfg', x)]
    r = subprocess.run(c, cwd=HERE / 'harness', env=dict(os.environ, CARGO_PKG_NAME='dex_codec115'), capture_output=True, text=True)
    bp.require(r.returncode == 0, r.stderr[-3000:])
    return [Obj(p.read_bytes()) for p in sorted(out.glob('*.rcgu.o')) if '.rcgu.o.rcgu' not in p.name]


class Target:
    def __init__(self):
        self.b = IMAGE.read_bytes()
        bp.require(digest(self.b) == SHA, 'wrong #115 image')
        self.secs = sections(self.b)
        _, fdes, _ = fde_extents(self.b)
        self.fde = {f['start']: f['end'] for f in fdes}
        self.got = {}
        for line in subprocess.check_output(['readelf', '-rW', IMAGE], text=True).splitlines():
            f = line.split()
            if len(f) >= 4 and f[2] == 'R_X86_64_RELATIVE': self.got[int(f[0], 16)] = int(f[3], 16)
            elif len(f) >= 5 and f[2] in ('R_X86_64_GLOB_DAT', 'R_X86_64_JUMP_SLOT'): self.got[int(f[0], 16)] = f[4].split('@')[0]

    def sec(self, va):
        return next((s['name'] for s in self.secs if s['address'] and s['address'] <= va < s['address'] + s['size']), None)

    def read(self, va, n):
        s = next(s for s in self.secs if s['address'] and s['address'] <= va < s['address'] + s['size'])
        o = s['offset'] + va - s['address']
        return self.b[o:o + n]


def pool_end(o, sx, val, size, at):
    """End of the constant: its symbol extent, its SHF_MERGE entry, or the section."""
    sec = o.sh[sx]
    if size: return val + size
    if sec[2] & 0x10 and sec[9] > 1: return (at // sec[9] + 1) * sec[9]
    return sec[5]


def constant(t, o, sx, at, end, dest):
    """Compare one constant, following its 8-byte pointers; return a description."""
    raw = o.data(sx)[at:end]
    inner = [r for r in o.rel.get(sx, []) if at <= r[0] < end]
    masked = {i for r in inner for i in range(r[0] - at, r[0] - at + 8)}
    have = t.read(dest, len(raw))
    same = all(raw[i] == have[i] for i in range(len(raw)) if i not in masked)
    if not inner:
        bp.require(same, f'data at {dest:#x}: {raw[:40]!r}')
        return (raw.decode('ascii') if raw.isascii() and raw.decode('ascii').isprintable() else raw.hex()[:64])
    bp.require(t.sec(dest) == '.data.rel.ro' and all(r[1] == 1 for r in inner), f'pointer constant at {dest:#x}')
    if len(raw) == 24 and len(inner) == 1:  # core::panic::Location {file ptr, len, line, column}
        held = t.got.get(dest)
        bp.require(isinstance(held, int), 'Location file')
        n, line, col = struct.unpack('<QII', have[8:])
        path = t.read(held, n)
        _, _, si, add = inner[0]
        _, _, fx, fv, _ = o.sym[si]
        ours = o.data(fx)[fv + add:][:struct.unpack_from('<Q', raw, 8)[0]] if fx else b''
        # A registry checkout prefix is build-machine state; crate path, line and column are not.
        # The node vendors serde_json under z_vendor; only crate-relative path, line and column are compared.
        tail = lambda x: re.sub(rb'^(?:.*/)?(?:registry/src/[^/]*|z_vendor|vendor)/([a-z_]+(?:-[a-z_]+)*)(?:-[0-9.]+)?/', rb'\1/', x)
        mine = struct.unpack('<II', raw[16:])
        where = f'{tail(path).decode()}:{line}:{col}'
        bp.require(tail(ours) == tail(path) and mine == (line, col), f'Location {where} here {tail(ours)}:{mine}')
        return where
    bp.require(same, f'pointer constant bytes at {dest:#x}')
    for off, _, si, _ in inner:
        held = t.got.get(dest + off - at)
        bp.require(isinstance(held, int) and (o.sym[si][2] and not o.sh[o.sym[si][2]][2] & 4 or held in t.fde), 'pointer')
    return f'{len(inner)} pointers'


def resolve(t, defs, o, start, size, rel, body):
    """Classify one relocation and check what the captured field points at."""
    off, kind, si, add = rel
    name, _, sx, val, sz = o.sym[si]
    dest = start + off + 4 + struct.unpack_from('<i', body, off)[0]
    row = {'offset': off, 'type': kind, 'addend': add, 'destination': hex(dest)}
    if kind in (9, 41, 42):
        bp.require(t.sec(dest) in ('.got', '.got.plt'), 'GOT destination')
        held = t.got.get(dest)
        bp.require(held is not None, 'empty GOT slot')
        if isinstance(held, str):
            bp.require(held == name, f'import {held} for {name}')
            return row | {'role': 'import', 'symbol': name}
        bp.require(held in t.fde, 'GOT slot is not a function')
        return row | {'role': 'function', 'symbol': name, 'function': hex(held)}
    if t.sec(dest) == '.plt':
        stub = t.read(dest, 6)
        bp.require(stub[:2] == b'\xff\x25' and dest % 16 == 0 and add == -4, 'PLT stub')
        held = t.got.get(dest + 6 + struct.unpack_from('<i', stub, 2)[0])
        bp.require(held == name, f'PLT {held} for {name}')
        return row | {'role': 'import', 'symbol': name}
    if sx and not name: name = next(y[0] for y in o.sym if y[1] == 2 and y[2] == sx) if o.sh[sx][2] & 4 else ''
    if not sx and name in defs: o, sx, val, sz = defs[name]
    if not sx or (o.sh[sx][2] & 4):
        bp.require(add == -4 and dest in t.fde, f'call destination {dest:#x} is not an FDE start')
        return row | {'role': 'function', 'symbol': name, 'function': hex(dest)}
    at = val + add + 4
    bp.require(0 <= at < o.sh[sx][5], 'data addend')
    inner = o.rel.get(sx, [])
    if inner and all(k == 2 for _, k, _, _ in inner):  # switch table of self-relative entries
        n = 0
        for io, _, isym, iadd in inner:
            if io < at: continue
            got, = struct.unpack('<i', t.read(dest + io - at, 4))
            bp.require(o.sym[isym][2] and dest + got == start + o.sym[isym][3] + iadd - (io - at), f'switch entry {n}')
            n += 1
        return row | {'role': 'switch', 'entries': n}
    return row | {'role': 'constant', 'value': constant(t, o, sx, at, pool_end(o, sx, val, sz, at), dest)}


def check(t, defs, o, sx, start, size, body):
    """Full comparison of one FDE; raises on any unexplained byte or destination."""
    src = o.data(sx)
    bp.require(t.fde.get(start) == start + size and len(src) == len(body) == size, 'extent')
    rels = [resolve(t, defs, o, start, size, r, body) for r in o.rel.get(sx, [])]
    stats = bp.compare(src, body, rels)
    bp.require(stats['relocation_qualified'], 'unmasked difference')
    return src, rels, stats


def assign(todo, calls):
    """Pick one instantiation per FDE so callee symbols and captured addresses are one-to-one.

    Writer instantiations can compile to equal bodies; only their callees tell them apart.
    """
    if not todo: return {}
    for h in sorted(todo[0][7], key=order):
        new = dict(calls)
        pairs = [p for r in h[4] if r['role'] == 'function' for p in ((('s', r['symbol']), r['function']), (('f', r['function']), r['symbol']))]
        if all(new.setdefault(k, v) == v for k, v in pairs):
            rest = assign(todo[1:], new)
            if rest is not None: return rest | {todo[0][3]: h}
    return None


def main():
    t = Target()
    text = next(s for s in t.secs if s['name'] == '.text')
    (ROOT / 'work').mkdir(exist_ok=True)
    rows, blob, controls, found, solved = [], bytearray(), 0, [], {}
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        cmd = rustc_command(str(Path(tmp) / 'cargo'))
        with ThreadPoolExecutor(4) as ex:
            objs = list(ex.map(lambda ip: build(cmd, Path(tmp) / str(ip[0]), ip[1][0], ip[1][1]), enumerate(PLAN)))
    for (cfg, units, types), built in zip(PLAN, objs):
        defs = {y[0]: (o, *y[2:]) for o in built for y in o.sym if y[0] and y[2] and y[2] < 0xff00}
        for ty, spec in types.items():
            for item in spec.split():
                start, size = int(item.split(':')[0], 16), int(item.split(':')[1])
                body = t.read(start, size)
                hits, errs = [], set()
                for o in built:
                    for name, st, sx, val, sz in o.sym:
                        if st != 2 or not sx or not re.search(rf'(?<![A-Za-z0-9_]){ty}(?![A-Za-z0-9_])', name) or sz != size or val: continue
                        try: hits.append((name, o, sx) + check(t, defs, o, sx, start, size, body))
                        except ValueError as e: errs.add(str(e))
                bp.require(hits, f'{start:#x} no match: {errs}')
                bp.require(len({h[3] for h in hits}) == 1, f'{start:#x} ambiguous')
                found.append((cfg, units, ty, start, size, body, defs, hits))
    for cfg, units, ty, start, size, body, defs, hits in found:
        group = [f for f in found if f[:2] == (cfg, units) and f[3] >> 24 == start >> 24]
        if (cfg, units, start >> 24) not in solved:
            solved[cfg, units, start >> 24] = assign(sorted(group, key=lambda f: len(f[7])), {})
        pick = solved[cfg, units, start >> 24]
        bp.require(pick, f'{start:#x} callee map is not one-to-one')
        name, o, sx, src, rels, stats = pick[start]
        bad = [(size + 1, None), (size, 0)] + [(size, r['offset']) for r in rels ]
        for n, i in bad:
            d = bytearray(body)
            if i is not None: d[i] ^= 1
            try: check(t, defs, o, sx, start, n, bytes(d))
            except ValueError: controls += 1; continue
            raise SystemExit(f'missed corruption {start:#x} {n} {i}')
        rows.append(dict(start=start, end=start + size, va=hex(start), type=ty, cfg=cfg, codegen_units=units, symbol=name,
                         file_offset=text['offset'] + start - text['address'], source_offset=len(blob),
                         source_body_sha256=digest(src), target_body_sha256=digest(body), relocations=rels, **stats))
        blob.extend(src)
    result = dict(work_item=HERE.name, target_sha256=SHA, records=rows, totals=bp.summarize(rows))
    for path, data in [(HERE / 'records.json', stable(json.dumps(result, indent=1) + '\n').encode()), (HERE / 'bodies.bin', bytes(blob))]:
        if '--write' in sys.argv: path.write_bytes(data)
        else: bp.require(path.read_bytes() == data, 'stale ' + path.name)
    print(HERE.name, len(rows), 'FDEs', result['totals'], controls, 'controls rejected')


if __name__ == '__main__':
    main()
