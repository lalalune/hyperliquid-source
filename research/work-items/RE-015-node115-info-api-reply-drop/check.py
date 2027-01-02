"""Compare rustc's drop_in_place of the /info reply with the #115 FDE 0x2ddfa00. Static; runs no node code.

check.py record DIR   build the harness into DIR, write bodies.bin and records.json
check.py rebuild DIR  build again and require the recorded body, relocations and symbols
check.py verify       check the recorded body against #115 (no build)
check.py self-test    corrupt the record in memory and require each corruption to be rejected
"""
import copy, hashlib, importlib.util, json, os, struct, subprocess, sys
from pathlib import Path

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
_spec = importlib.util.spec_from_file_location(
    'info_api_batch_9', HERE.parent / 'RE-015-node115-info-api-identity-batch-9/verify.py')
batch9 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(batch9)
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-002-node115-std-census')]
from byte_progress import compare
from census import object_functions

START, END = 0x2DDFA00, 0x2DDFA98
SYMBOL = '_ZN4core3ptr33drop_in_place$LT$mylib..Reply$GT$'
HANDLER = 'myinner..axum..Handler$LT$$LP$M$C$T1$C$T2$C$T3$RP$$C$S$GT$$GT$4call28_'
BUILD = ['cargo', '+1.95.0', 'rustc', '-p', 'mybin', '--bin', 'mybin', '--release', '--offline', '--locked', '--', '-C', 'save-temps']
DESTINATIONS = {
    '_ZN4core3ptr49drop_in_place$LT$http..header..map..HeaderMap$GT$': 0x2DF93D0,
    '_ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$': 0x2DF7C40,
    '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': 0x64DF4C0,
    '_Unwind_Resume': 0x63F0A50,
}
sha = lambda b: hashlib.sha256(b).hexdigest()


def require(ok, what):
    if not ok:
        raise SystemExit('rejected: ' + what)


def build(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS='--cap-lints=allow')
    for old in (Path(target_dir) / 'release/deps').glob('mybin*'):
        old.unlink()
    subprocess.run(BUILD, cwd=HERE / 'harness', env=env, check=True)
    found = []
    for path in sorted((Path(target_dir) / 'release/deps').glob('mybin-*.o')):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF':
            continue
        for names, code, rows in object_functions(raw):
            if names[0].startswith(SYMBOL):
                found.append((bytes(code), rows, batch9.relocation_symbols(raw, names[0], {})))
    require(len(found) == 1, 'one rebuilt reply destructor')
    return found[0]


def baseline(target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS='--cap-lints=allow')
    subprocess.run(BUILD, cwd=HERE.parent / 'RE-015-node115-info-api-identity-batch-10/harness', env=env, check=True)
    lengths = []
    for path in sorted((Path(target_dir) / 'release/deps').glob('mybin-*.o')):
        raw = path.read_bytes()
        if raw[:4] == b'\x7fELF':
            lengths += [len(code) for names, code, rows in object_functions(raw) if names[0].startswith(SYMBOL)]
    print('negative: the batch-10 three-variant Reply gives drop_in_place<Reply> of', lengths, 'B (node', END - START, 'B); handler', handler_length(target_dir), 'B')


def handler_length(target_dir):
    lengths = []
    for path in sorted((Path(target_dir) / 'release/deps').glob('mybin-*.o')):
        raw = path.read_bytes()
        if raw[:4] == b'\x7fELF':
            lengths += [len(code) for names, code, rows in object_functions(raw) if HANDLER in names[0]]
    return lengths


def destination(target, offset, addend):
    field, = struct.unpack_from('<i', target, offset)
    return START + offset + field - addend


def check(doc, blob, node=None):
    node = node or batch9.Node()
    require(doc['target_sha256'] == batch9.SHA, 'target digest')
    require(node.fdes.get(START) == END, 'FDE extent')
    r = doc['records'][0]
    require((r['start'], r['end']) == (START, END), 'extent')
    target = node.read(START, END - START)
    source = blob[r['source_offset']:r['source_offset'] + END - START]
    require(sha(blob) == doc['bodies_sha256'] and sha(source) == r['source_body_sha256'], 'source digest')
    require(sha(target) == r['target_body_sha256'], 'target body digest')
    c = compare(source, target, r['relocations'])
    require(not c['non_relocation_difference_offsets'], 'bytes outside relocations')
    require(len(r['relocation_symbols']) == len(r['relocations']), 'symbol count')
    for rel, name in zip(r['relocations'], r['relocation_symbols']):
        key = next((k for k in DESTINATIONS if name.startswith(k)), None)
        require(key is not None, 'unknown relocation symbol ' + name)
        require(destination(target, rel['offset'], rel['addend']) == DESTINATIONS[key], 'destination of ' + name)
    return {'windows': 1, 'bytes': END - START, 'raw_equal_bytes': sum(a == b for a, b in zip(source, target)),
            'relocations': len(r['relocations'])}


def load():
    return json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_267_0104), (HERE / 'bodies.bin').read_bytes()


def record(target_dir):
    code, rows, names = build(target_dir)
    node = batch9.Node()
    target = node.read(START, END - START)
    require(len(code) == len(target), 'length %d vs %d' % (len(code), len(target)))
    doc = {'target_sha256': batch9.SHA, 'bodies_sha256': sha(code), 'rustc': '1.95.0 (59807616e 2026-04-14)',
           'records': [{'start': START, 'end': END, 'symbol': SYMBOL, 'source_offset': 0,
                        'target_body_sha256': sha(target), 'source_body_sha256': sha(code),
                        'relocations': [{'offset': o, 'kind': k, 'addend': a, 'width': 4} for o, k, a in rows],
                        'relocation_symbols': names}]}
    print('verified', check(doc, code, node))
    (HERE / 'bodies.bin').write_bytes(code)
    (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n')


def rebuild(target_dir):
    doc, blob = load()
    code, rows, names = build(target_dir)
    r = doc['records'][0]
    require(code == blob, 'rebuilt body')
    require([{'offset': o, 'kind': k, 'addend': a, 'width': 4} for o, k, a in rows] == r['relocations'], 'rebuilt relocations')
    require(names == r['relocation_symbols'], 'rebuilt symbols')
    print('rebuild: identical body, relocations and symbols')
    print('negative: with this Reply form the /info handler body (node 0x2e3ed10, 10179 B) rebuilds as', handler_length(target_dir), 'B')


def self_test():
    doc, blob = load(); node = batch9.Node()
    def flip(d, b): b[0x10] ^= 1
    def rehash(d, b): b[0x10] ^= 1; d['bodies_sha256'] = sha(bytes(b)); d['records'][0]['source_body_sha256'] = sha(bytes(b))
    def drop_rel(d, b): d['records'][0]['relocations'].pop(); d['records'][0]['relocation_symbols'].pop()
    def move_rel(d, b): d['records'][0]['relocations'][0]['offset'] += 1
    def wrong_dest(d, b): s = d['records'][0]['relocation_symbols']; i = next(i for i, n in enumerate(s) if 'HeaderMap' in n); j = next(i for i, n in enumerate(s) if 'Value' in n); s[i], s[j] = s[j], s[i]
    def short(d, b): d['records'][0]['end'] -= 1
    def target(d, b): d['target_sha256'] = '0' * 64
    for name, f in [('flipped body', flip), ('rehashed instruction change', rehash), ('dropped relocation', drop_rel),
                    ('moved relocation', move_rel), ('swapped destinations', wrong_dest), ('shortened extent', short), ('target digest', target)]:
        d, b = copy.deepcopy(doc), bytearray(blob); f(d, b)
        try:
            check(d, bytes(b), node)
        except SystemExit as e:
            print(name, '->', e); continue
        raise SystemExit('self-test failed: accepted ' + name)
    print('self-test passed: 7 corrupted records rejected')


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'verify'
    if cmd == 'record': record(sys.argv[2])
    elif cmd == 'rebuild': rebuild(sys.argv[2])
    elif cmd == 'baseline': baseline(sys.argv[2])
    elif cmd == 'self-test': self_test()
    else: print('verified', check(*load()))
