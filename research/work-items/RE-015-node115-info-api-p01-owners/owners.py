import bisect, hashlib, json, struct, sys
from pathlib import Path
import numpy as np
import capstone

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = [0x2977910, 0x2977cd0, 0x29e8ec0, 0x29f0bd0, 0x2972200, 0x29f09e0, 0x2dd6b50, 0x2967b00,
           0x2a66330, 0x2a64e20, 0x2a64be0, 0x2aab980, 0x29e8830, 0x22b9fe0, 0x2a6ab20,
           0x2f145c0, 0x2f14860, 0x2f055b0, 0x2f0f090, 0x22b1f80, 0x22b45c0, 0x2973440]
PAIR = (0x2977910, 0x2977cd0)
raw = BIN.read_bytes()
assert hashlib.sha256(raw).hexdigest() == SHA
def sections():
    sh = struct.unpack_from('<Q', raw, 40)[0]; es, n, si = struct.unpack_from('<HHH', raw, 58)
    so = struct.unpack_from('<Q', raw, sh + si * es + 24)[0]
    out = {}
    for i in range(n):
        o = sh + i * es
        nm, _t, _f, va, off, sz = struct.unpack_from('<IIQQQQ', raw, o)
        out[raw[so + nm: raw.index(b'\0', so + nm)].decode()] = (va, off, sz)
    return out
S = sections()
tv, to, ts = S['.text']
text = np.frombuffer(raw, dtype=np.uint8, count=ts, offset=to).astype(np.int64)
rel_by_add = {}
v, o, s = S['.rela.dyn']
for p in range(o, o + s, 24):
    off, info, add = struct.unpack_from('<QQq', raw, p)
    if info & 0xffffffff == 8:
        rel_by_add.setdefault(add, []).append(off)
d32 = text[:-3] | (text[1:-2] << 8) | (text[2:-1] << 16) | (text[3:] << 24)
d32 = np.where(d32 >= 2 ** 31, d32 - 2 ** 32, d32)
dest = tv + np.arange(len(d32)) + 4 + d32
_s, ordered, _g = fde_extents(raw)
starts = [f['start'] for f in ordered]
def fde_of(va):
    i = bisect.bisect_right(starts, va) - 1
    return ordered[i] if i >= 0 and va < ordered[i]['end'] else None
def load_windows():
    rows = []
    paths = sorted((ROOT / 'research/byte-windows').glob('*.json')) + [ROOT / 'research/byte-windows.json']
    for p in paths:
        d = json.loads(p.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
        for w in (d if isinstance(d, list) else d.get('windows', [])):
            if w.get('target') == 'node115':
                rows.append((w['start'], w['end'], w.get('component'), w['id']))
    rows.sort()
    return rows
W = load_windows()
WS = [w[0] for w in W]
def window_of(va):
    i = bisect.bisect_right(WS, va) - 1
    while i >= 0 and W[i][0] <= va:
        if va < W[i][1]:
            return {'id': W[i][3], 'component': W[i][2]}
        i -= 1
    return None
rv, ro, rs = S['.rodata']
rel_at = {}
for add_, offs in rel_by_add.items():
    for off in offs:
        rel_at[off] = add_
def rd(va, n):
    for name in ('.rodata', '.data.rel.ro', '.text'):
        v, o, s = S[name]
        if v <= va and va + n <= v + s:
            return raw[o + va - v: o + va - v + n]
    return None
def location(va):
    if va not in rel_at:
        return None
    ptr = rel_at[va]; b = rd(va + 8, 16)
    if b is None or not (rv <= ptr < rv + rs):
        return None
    ln, line, col = struct.unpack('<QII', b)
    if not (4 <= ln <= 200 and 1 <= line <= 200000 and 1 <= col <= 1000):
        return None
    f = rd(ptr, ln)
    if f is None or not f.endswith(b'.rs') or not all(32 <= c < 127 for c in f):
        return None
    return f.decode()
def crate_of(path):
    q = path.split('/')
    for i, part in enumerate(q):
        if part in ('src', 'library') and i > 0:
            return q[i - 1]
    return q[0]
DV, _DO, DS = S['.data.rel.ro']
def profile(f):
    lo, hi = f['start'] - tv, f['end'] - tv
    seen = {}
    seg = dest[lo:hi - 3]
    for p in np.nonzero((seg >= DV) & (seg < DV + DS))[0]:
        loc = location(int(seg[int(p)]))
        if loc:
            c = crate_of(loc)
            seen[c] = seen.get(c, 0) + 1
    return dict(sorted(seen.items()))
def snapshot_callers():
    # Sites whose callers observations.json lists because their function was unregistered when it was written.
    old = json.loads((HERE / 'observations.json').read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    return {r['site'] for f in old['functions'] for r in f['referrers'] if r.get('callers_of_fde') is not None}
SNAPSHOT = snapshot_callers() if '--check' in sys.argv else None
def lists_callers(va, f):
    # --check recomputes the listed callers from the binary even if the function was registered later.
    return hex(va) in SNAPSHOT if SNAPSHOT is not None else window_of(f['start']) is None and f['start'] not in TARGETS
def site(va, kind):
    f = fde_of(va)
    up = None
    if f and lists_callers(va, f):
        up = [{'site': hex(tv + int(q) - 1), 'fde': [hex(g['start']), hex(g['end'])] if g else None, 'window': window_of(g['start']) if g else None} for q in np.nonzero(dest == f['start'])[0] for g in [fde_of(tv + int(q))]]
    return {'callers_of_fde': up, 'site': hex(va), 'kind': kind, 'fde': [hex(f['start']), hex(f['end'])] if f else None,
            'window': window_of(f['start']) if f else None, 'location_crates': profile(f) if f else None}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_insn_cache = {}
def insns(f):
    k = f['start']
    if k not in _insn_cache:
        code = raw[to + f['start'] - tv: to + f['end'] - tv]
        _insn_cache[k] = [(i.address, i.size, i.mnemonic, i.op_str) for i in md.disasm(code, f['start'])]
    return _insn_cache[k]
def decoded_target(va_field, t):
    f = fde_of(va_field)
    if not f:
        return None
    for a, n, mn, ops in insns(f):
        if a < va_field < a + n:
            if mn in ('call', 'jmp') and ops.startswith('0x') and int(ops, 16) == t:
                return 'call rel32' if mn == 'call' else 'jmp rel32'
            if 'rip' in ops and ('0x%x' % t) in ''.join(c for c in ops):
                return 'rip-relative ' + mn
            if 'rip' in ops:
                import re
                m = re.search(r'rip ([+-]) (0x[0-9a-f]+)', ops)
                if m:
                    d = int(m.group(2), 16) * (1 if m.group(1) == '+' else -1)
                    if a + n + d == t:
                        return 'rip-relative ' + mn
            return None
    return None
def referrers(t):
    out = []
    for p in np.nonzero(dest == t)[0]:
        va = tv + int(p)
        kind = decoded_target(va, t)
        if kind:
            out.append(site(va - 1 if kind.endswith('rel32') else va, kind))
    for slot in rel_by_add.get(t, []):
        hits = np.nonzero(dest == slot)[0]
        if not len(hits):
            out.append({'site': hex(slot), 'kind': 'RELATIVE data pointer', 'fde': None, 'window': None})
        for p in hits:
            va = tv + int(p)
            if decoded_target(va, slot):
                out.append(site(va, 'via GOT/data slot ' + hex(slot)))
    return out
obs = {'target_sha256': SHA, 'functions': []}
for t in TARGETS:
    f = fde_of(t)
    assert f and f['start'] == t, hex(t)
    obs['functions'].append({'start': hex(t), 'end': hex(f['end']), 'bytes': f['end'] - t,
                             'registered': window_of(t), 'location_crates': profile(f), 'referrers': referrers(t)})
a, b = PAIR
fa, fb = fde_of(a), fde_of(b)
ba = raw[to + a - tv: to + fa['end'] - tv]; bb = raw[to + b - tv: to + fb['end'] - tv]
obs['pair'] = {'a': hex(a), 'b': hex(b), 'len': [len(ba), len(bb)],
               'differing_offsets': [hex(i) for i in range(min(len(ba), len(bb))) if ba[i] != bb[i]]}
for fn in obs['functions']:
    print(fn['start'], fn['bytes'], 'registered:', fn['registered'], 'locations', fn['location_crates'])
    for r in fn['referrers']:
        print('   ', r['kind'], r['site'], 'fde', r['fde'], 'window', r['window'], 'locations', r.get('location_crates'))
        for u in (r.get('callers_of_fde') or []):
            print('       <-', u['site'], 'fde', u['fde'], 'window', u['window'])
print('pair', obs['pair'])
out = HERE / 'observations.json'
text_out = json.dumps(obs, indent=1, sort_keys=True) + '\n'
def static(o):
    if isinstance(o, dict):
        return {k: static(v) for k, v in o.items() if k not in ('window', 'registered')}
    if isinstance(o, list):
        return [static(v) for v in o]
    return o
if '--check' in sys.argv:
    old = json.loads(out.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    assert static(old) == static(obs), 'observations.json differs outside registry fields'
    print('check: observations.json reproduces (binary-derived fields)')
    if old != obs:
        print('note: registry fields changed since generation (windows registered later)')
else:
    out.write_text(text_out)
