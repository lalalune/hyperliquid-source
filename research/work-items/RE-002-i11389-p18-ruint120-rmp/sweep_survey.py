import sys
sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parent))
import census
from pathlib import Path
img = census.Image()
T = [0x43c3c20, 0x43c3e10, 0x43c4270, 0x43c44c0, 0x43cb2a0, 0x4199e30]
codes = {t: img.read(t, img.fdes[t]) for t in T}
best, lens = {}, {}
for p in sorted(Path(sys.argv[1]).rglob('*.rcgu.o')):
    b = p.read_bytes()
    if b[:4] != b'\x7fELF':
        continue
    for sym, body, rel in census.functions(b):
        if 'ruint7support5serde81' in sym or ('serialize_bytes' in sym and 'rmp' in sym) or 'serialize_field' in sym:
            key = 'ruint' if 'ruint' in sym else ('sbytes' if 'serialize_bytes' in sym else 'field')
            lens.setdefault(key, set()).add(len(body))
            for t, c in codes.items():
                if len(c) == len(body):
                    r = census.compare(body, c, census.plain(rel))
                    best[t] = max(best.get(t, (False, -1, '')), (r['relocation_qualified'], r['raw_equal_bytes'], sym[-20:]))
for t in T:
    print(hex(t), len(codes[t]), best.get(t))
print('ruint lengths', sorted(lens.get('ruint', ())))
print('sbytes lengths', sorted(lens.get('sbytes', ())))
