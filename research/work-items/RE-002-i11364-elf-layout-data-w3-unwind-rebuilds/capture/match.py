"""MIT. RE-002 #11364 elf-layout-data w3 wave 6: bind captured objects to open FDEs.

match.py CAPDIR NAME PACKET OUTDIR reads every relocatable ELF object in CAPDIR and gives them to
extract.py's unchanged Matcher (same size, equal code outside relocation fields, equal unwind record).
Matches go to OUTDIR/<slug>.json in extract.py's format, for register.py (W3_EXTRACT=OUTDIR).
"""
import importlib.util, json, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location('w3x', Path(__file__).resolve().parents[1] / 'extract.py')
X = importlib.util.module_from_spec(spec); spec.loader.exec_module(X)
_T = {}
def target():
    if 't' not in _T:
        _T['t'] = X.unwind.load_target(); _T['todo'] = X.open_functions(_T['t'])
    return _T['t'], _T['todo']
def match(cap, name, packet, out):
    t, todo = target()
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    found = set()
    for p in out.glob('*.json'):
        found |= {r['start'] for r in json.loads(p.read_text())['records']}
    m = X.Matcher(t, todo, found)
    blobs = []
    for p in sorted(Path(cap).glob('*.o')):
        b = p.read_bytes()
        try:
            X.unwind.Object(b)
        except Exception:  # truncated or foreign object left by a failed build
            continue
        blobs.append(b)
    t0 = time.time()
    res = m.add_objects(name, blobs)
    doc = dict(res, packet=packet, found=len(m.rows), seconds=round(time.time() - t0), records=[m.rows[s] for s in sorted(m.rows)])
    if m.rows:
        (out / (X.extract.slug(name) + '.json')).write_text(json.dumps(doc, sort_keys=True) + '\n')
    return doc
if __name__ == '__main__':
    d = match(*sys.argv[1:5])
    print(json.dumps({k: v for k, v in d.items() if k != 'records'}, sort_keys=True))
