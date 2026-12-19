import bisect, collections, hashlib, json, struct, sys
from pathlib import Path
import numpy as np
import capstone
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [0x2aeaef0, 0x2cb6500, 0x2c7fd80, 0x296a390, 0x2972390, 0x29837a0]
CONTROLS = [0x2e3ed10, 0x29738e0]
CONTEXT = [0x2b7d0a0, 0x2cfa800]
raw = BIN.read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
def sections():
    sh = struct.unpack_from('<Q', raw, 40)[0]; es, n, si = struct.unpack_from('<HHH', raw, 58)
    so = struct.unpack_from('<Q', raw, sh + si * es + 24)[0]
    out = {}
    for i in range(n):
        o = sh + i * es
        nm, _t, _f, va, off, sz = struct.unpack_from('<IIQQQQ', raw, o)
        name = raw[so + nm: raw.index(b'\0', so + nm)].decode()
        out[name] = (va, off, sz)
    return out
S = sections()
def rd(va, n):
    for name in ('.rodata', '.data.rel.ro', '.text'):
        v, o, s = S[name]
        if v <= va and va + n <= v + s:
            return raw[o + va - v: o + va - v + n]
    return None
rel = {}
v, o, s = S['.rela.dyn']
for p in range(o, o + s, 24):
    off, info, add = struct.unpack_from('<QQq', raw, p)
    if info & 0xffffffff == 8:
        rel[off] = add
rv, ro, rs = S['.rodata']
def location(va):
    if va not in rel:
        return None
    ptr = rel[va]; b = rd(va + 8, 16)
    if b is None or not (rv <= ptr < rv + rs):
        return None
    ln, line, col = struct.unpack('<QII', b)
    if not (4 <= ln <= 200 and 1 <= line <= 200000 and 1 <= col <= 1000):
        return None
    f = rd(ptr, ln)
    if f is None or not f.endswith(b'.rs') or not all(32 <= c < 127 for c in f):
        return None
    return f.decode(), line, col
_s, ordered, _g = fde_extents(raw)
starts = [f['start'] for f in ordered]
def fde_of(va):
    i = bisect.bisect_right(starts, va) - 1
    return ordered[i] if i >= 0 and va < ordered[i]['end'] else None
def body(f):
    return rd(f['start'], f['end'] - f['start'])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); md.detail = True
def refs(f):
    locs = []; calls = []
    for ins in md.disasm(body(f), f['start']):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                l = location(t)
                if l: locs.append((hex(t),) + l)
        if ins.mnemonic == 'call' and ins.operands[0].type == capstone.x86.X86_OP_IMM:
            calls.append(ins.operands[0].imm)
    return locs, calls
def crate_of(path):
    if path.startswith('/rustc/'):
        return 'sysroot'
    if '/z_vendor/' in path:
        return 'z_vendor:' + path.split('/z_vendor/')[1].split('/')[0]
    p = path.split('/')
    return p[0] if len(p) > 1 else path
tv, to, ts = S['.text']
arr = np.frombuffer(raw, dtype=np.uint8, count=ts, offset=to)
pos = np.nonzero(arr[:-5] == 0xe8)[0]
d = np.frombuffer(raw[to:to + ts - 1].ljust(ts + 4, b'\0'), dtype=np.uint8)
disp = (d[pos + 1].astype(np.int64) | (d[pos + 2].astype(np.int64) << 8) | (d[pos + 3].astype(np.int64) << 16) | (d[pos + 4].astype(np.int64) << 24))
disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
tgt = tv + pos + 5 + disp
report = dict(target=dict(path='artifacts/node/115/hl-node', sha256=SHA), functions=[])
for t in TARGETS + CONTROLS + CONTEXT:
    f = fde_of(t); assert f and f['start'] == t, hex(t)
    locs, _ = refs(f)
    files = collections.Counter(l[1] for l in locs)
    sites = [int(tv + p) for p in pos[tgt == t]]
    callers = []
    for sva in sites:
        cf = fde_of(sva)
        if not cf: continue
        ins = next(md.disasm(rd(sva, 5), sva), None)
        if ins is None or ins.mnemonic != 'call': continue
        cl, _ = refs(cf)
        callers.append(dict(site=hex(sva), fde=hex(cf['start']), size=cf['end'] - cf['start'], location_files=dict(collections.Counter(l[1] for l in cl))))
    report["functions"].append(dict(role="control" if t in CONTROLS else "context" if t in CONTEXT else "subject", start=hex(t), end=hex(f['end']), size=f['end'] - f['start'], location_refs=len(locs),
        location_files=dict(files.most_common()), crates=dict(collections.Counter(crate_of(l[1]) for l in locs).most_common()), direct_callers=callers))
print(json.dumps(report, indent=1))
