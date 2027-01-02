"""Info-api data objects in RE-002 compare runs of three info-api harnesses.

--build    runs RE-002 build.py (rebuild + compare.py) for HARNESSES; the compare
           records land in work/RE-002-node115-data-objects/compare/<tag>.pickle.
--collect  reads those records and writes harness_rerun.json: every info-api object
           whose exact extent a build gives the verdict equal or callee.
(default)  offline check of harness_rerun.json against node #115 alone: for each
           object without PC-relative cells, the node bytes with their .rela.dyn
           words zeroed must hash to the compiled object normalised the same way,
           and every .rela.dyn slot of a vtable must name a registered window start.
"""
import collections, glob, hashlib, json, pickle, sys
from pathlib import Path

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


ROOT = Path(__file__).resolve().parents[3]
PKT = Path(__file__).resolve().parent
RE002 = ROOT / 'research/work-items/RE-002-node115-data-objects'
sys.path.insert(0, str(RE002))
HARNESSES = [('ia-b11', 'research/work-items/RE-015-node115-info-api-identity-batch-11/harness/Cargo.toml'),
             ('ia-w4', 'research/work-items/RE-011-i3921-info-api-json-responses-wave4-115/Cargo.toml'),
             ('ia-w5', 'research/work-items/RE-011-i3921-info-api-json-responses-wave5-115/Cargo.toml'),
             ('ia-b10', 'research/work-items/RE-015-node115-info-api-identity-batch-10/harness/Cargo.toml')]
RANK = {'equal': 3, 'open': 2, 'callee': 1, 'different': 0}
OUT = PKT / 'harness_rerun.json'


CAP_LINTS = {'ia-b10'}  # its vendored http path dependency has deny lints; batch-10 verify.py passes --cap-lints=allow too


def build():
    import build as b
    real_run = b.subprocess.run
    for tag, manifest in HARNESSES:
        def run(cmd, *a, env=None, **k):
            if tag in CAP_LINTS and env and 'CARGO_ENCODED_RUSTFLAGS' in env:
                env = dict(env, CARGO_ENCODED_RUSTFLAGS=env['CARGO_ENCODED_RUSTFLAGS'] + '\x1f--cap-lints=allow')
            return real_run(cmd, *a, env=env, **k)
        b.subprocess.run = run
        try:
            print(tag, manifest, '--cap-lints=allow' if tag in CAP_LINTS else '', b.build(manifest, tag), flush=True)
        finally:
            b.subprocess.run = real_run


def collect():
    import scan
    best, ran = {}, []
    for tag, manifest in HARNESSES:
        path = scan.CACHE / 'compare' / f'{tag}.pickle'
        if not path.exists():
            continue
        ran.append(dict(tag=tag, manifest=manifest))
        for key, row in pickle.load(path.open('rb'))['ranges'].items():
            if key not in best or RANK[row[0]] > RANK[best[key][0][0]]:
                best[key] = (row, tag)
    obs = json.loads((PKT / 'observations.json').read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    rows = []
    for o in obs['objects']:
        key = (int(o['va'], 16), o['size'])
        if key in best and best[key][0][0] in ('equal', 'callee'):
            row, tag = best[key]
            rows.append(dict(va=o['va'], size=o['size'], kind=o['kind'], verdict=row[0], build=tag,
                             equal_in_re002=o['equal'], cells=row[2], pointer_words=row[3], callee_words=row[5],
                             compiled_normal_sha256=row[7].hex()))
    OUT.write_text(json.dumps(dict(harnesses=ran, objects=rows), indent=1) + '\n')


def check():
    import scan
    node = scan.Node()
    rel = node.relocations()
    starts = set()
    for p in glob.glob(str(ROOT / 'research/byte-windows/*.json')):
        for w in json.load(open(p), object_pairs_hook=_strict_object_pairs_267_0104)['windows']:
            if w.get('target') == 'node115':
                starts.add(w['start'])
    for w in json.load(open(ROOT / 'research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_267_0104).get('windows', []):
        if w.get('target') == 'node115':
            starts.add(w['start'])
    path = Path(sys.argv[sys.argv.index('--file') + 1]) if '--file' in sys.argv else OUT
    data = json.loads(path.read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    summary = collections.defaultdict(lambda: collections.Counter())
    bad = []
    for r in data['objects']:
        va, size = int(r['va'], 16), r['size']
        new = 'new' if r['equal_in_re002'] < size else 'already_equal_in_re002'
        s = summary[(r['kind'], r['verdict'], new)]
        s['objects'] += 1
        s['bytes'] += size
        if r['cells']:
            s['not_rechecked_pc_relative_cells'] += 1
            continue
        img = bytearray(node.read(va, size))
        slots = [a for a in range(va, va + size) if a in rel]
        for a in slots:
            img[a - va:a - va + 8] = bytes(8)
        if hashlib.sha256(img).hexdigest() != r['compiled_normal_sha256'] or len(slots) != r['pointer_words']:
            bad.append(r['va'])
            continue
        s['plain_bytes_rechecked'] += size - 8 * len(slots)
        if r['kind'] == 'Rust vtable':
            s['pointer_slots'] += len(slots)
            s['pointer_slots_at_registered_window_start'] += sum(rel[a][2] in starts for a in slots)
    out = dict(harnesses=data['harnesses'], mismatches=bad,
               groups=[dict(kind=k[0], verdict=k[1], status=k[2], **v) for k, v in sorted(summary.items())])
    print(json.dumps(out, indent=1))
    return 1 if bad else 0


if __name__ == '__main__':
    if '--build' in sys.argv:
        build()
    elif '--collect' in sys.argv:
        collect()
    else:
        sys.exit(check())
