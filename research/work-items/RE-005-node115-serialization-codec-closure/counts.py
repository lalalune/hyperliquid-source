"""Split the serialization-owned rows of inventory.tsv into raw-equal, equal-outside-relocations and uncompared,
from the generated research/catalogue/byte-coverage.json. Prints the numbers progress.json carries."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent

rows = [line.rstrip('\n').split('\t') for line in (PACKET / 'inventory.tsv').read_text(encoding="utf-8").splitlines()[1:]]
own = {int(r[0], 16): int(r[1], 16) for r in rows if r[6] == 'serialization'}
cov = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text(encoding="utf-8"))
found = {}
for w in cov['windows']:
    if w.get('target') == 'node115' and own.get(w['start']) == w['end']:
        found.setdefault(w['start'], []).append(w)
raw = sorted(s for s, ws in found.items() if any(w['raw_equal'] for w in ws))
norm = sorted(s for s, ws in found.items() if s not in raw and any(w.get('relocation_qualified') for w in ws))
other = sorted(s for s in found if s not in raw and s not in norm)
missing = sorted(set(own) - set(found))
size = lambda xs: sum(own[s] - s for s in xs)
print(f'serialization inventory {len(own)} functions, {size(own)} B')
print(f'raw-equal {len(raw)} ({size(raw)} B)')
print(f'equal outside relocation fields only {len(norm)} ({size(norm)} B)')
print(f'compared, neither {len(other)}: ' + ' '.join(hex(s) for s in other))
print(f'uncompared {len(missing)}: ' + ' '.join(hex(s) for s in missing))
print('relocation-only addresses: ' + ' '.join(hex(s) for s in norm))
