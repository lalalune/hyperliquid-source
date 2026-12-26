"""Own scan of node #115 (read as data): FDE starts, first-party Location records, who loads them, direct callers.
Writes scan.pickle. Registry windows come from tools/byte_progress.py (read only)."""
import hashlib, pickle, re, struct, sys
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[4]; HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress, fde_extents
B = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(B).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
off, = struct.unpack_from('<Q', B, 40); sz, n, ni = struct.unpack_from('<HHH', B, 58)
rows = [struct.unpack_from('<IIQQQQIIQQ', B, off + sz * i) for i in range(n)]
t = rows[ni][4]; SEC = {B[t + r[0]:B.index(b'\0', t + r[0])].decode(): r for r in rows}
def offset(va):
    for r in rows:
        if r[2] & 2 and r[1] != 8 and r[3] <= va < r[3] + r[5]: return va - r[3] + r[4]
r = SEC['.rela.dyn']
REL = {va: v for va, i, v in struct.iter_unpack('<QQq', B[r[4]:r[4] + r[5]]) if i == 8}
LOC = {}
for va, p in REL.items():
    o = offset(va)
    if o is None: continue
    ln, line, col = struct.unpack_from('<QII', B, o + 8)
    if 3 < ln < 200 and 0 < line < 200000 and 0 < col < 1000:
        q = offset(p)
        if q and B[q:q + ln].endswith(b'.rs'): LOC[va] = (B[q:q + ln].decode('latin1'), line, col)
F = sorted((x['start'], x['end']) for x in fde_extents.eh_frame_records(B)[1]); S = [a for a, _ in F]
def inside(va):
    i = bisect_right(S, va) - 1
    return S[i] if i >= 0 and va < F[i][1] else None
r = SEC['.text']; T, base = B[r[4]:r[4] + r[5]], r[3]; END = dict(F)
callers, loads = defaultdict(list), defaultdict(list)
for m in re.finditer(rb'(?s)[\xe8\xe9](?=(....))', T):
    d = base + m.start() + 5 + struct.unpack('<i', m[1])[0]
    if d in END: callers[d].append((inside(base + m.start()), base + m.start()))
for m in re.finditer(rb'(?s)\xff[\x15\x25](?=(....))', T):
    d = REL.get(base + m.start() + 6 + struct.unpack('<i', m[1])[0])
    if d in END: callers[d].append((inside(base + m.start()), base + m.start()))
for m in re.finditer(rb'(?s)[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(....))', T):
    d = base + m.start() + 7 + struct.unpack('<i', m[1])[0]
    if d in LOC: loads[inside(base + m.start())].append((base + m.start(), d))
want = set(callers)
slots = defaultdict(list)          # code pointers in data
for va, v in REL.items():
    if v in END: slots[v].append(va)
reg = {w['start']: {k: w.get(k) for k in ('start', 'end', 'component', 'dependency', 'label')}
       for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115'}
pickle.dump(dict(END=END, LOC=LOC, callers=dict(callers), loads=dict(loads), slots=dict(slots), reg=reg), open(HERE / 'scan.pickle', 'wb'))
print(len(END), 'FDEs', len(LOC), 'Locations', len(reg), 'node115 windows')
