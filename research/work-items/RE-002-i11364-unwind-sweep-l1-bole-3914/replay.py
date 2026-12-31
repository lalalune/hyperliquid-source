"""RE-002 #11364 #3914. Recheck four node #115 lending frames and the simulator's data."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
P = HERE.parent
OLD = P/'RE-001-i3914-bole-unwind'
U = runpy.run_path(str(OLD/'verify.py'))
W = runpy.run_path(str(P/'RE-001-i3914-writer-fields-115/verify.py'))
uc, R, V, encoded, sha, require = (W[k] for k in ('uc', 'R', 'V', 'encoded', 'sha', 'require'))
import unwind_registry as registry

A = 0x5491190
ARCHIVE = HERE/'simulation.json.xz'


def capture(directory, t):
    paths = sorted((directory/'build/release/deps').glob('bv_fin.*.o'))
    files = [(p.name, p.read_bytes()) for p in paths if p.read_bytes()[:4] == b'\x7fELF']
    built = R['Built'](files)
    (o, sym), = [pair for pair in built.size[4772] if 'user_state8simulate' in pair[1][0]]
    code, fields = built.function(o, sym)
    for _, _, _, desc in fields:
        V['normalize'](desc)
    row = U['EX']['records']([o.data], {registry.frame_digest(t.frame(A)): [A]}, t)[A]
    require(row['symbol'] == sym[0], 'simulator symbol')
    return dict(code=code.hex(), fields=fields, source=row, target=uc.SHA256)


def check_frames(t, current):
    old = json.loads((OLD/'records.json').read_bytes())
    require([r['pc'] for r in old] == list(U['SIZES']), 'prior records')
    layout = U['REG']['Layout'](t)
    lines = ['start\tpacket\tresult\trecord\tsymbol']
    for r in old:
        a = r['pc']
        node = t.frame(a)
        want = registry.frame_digest(node)
        src = r['source']
        if a == A:
            prior = registry.compiled_frame(src)
            require(prior['cfa'] == node['cfa']+bytes(4) and src['record'] != want, 'padding control')
            require(src['lsda'] == current['lsda'] and src['cie'] == current['cie'], 'CIE or LSDA changed')
            src = current
        frame = registry.compiled_frame(src)
        require(src['start'] == a and registry.frame_digest(frame) == src['record'] == want, 'record hash')
        require(all(frame[k] == node[k] for k in (*uc.FIELDS, 'sites', 'filters')), 'frame')
        placed = U['REG']['from_object'](src, layout)
        require(isinstance(placed, dict), 'frame placement')
        windows = U['REG']['lines_for'](a, placed, ('l1-shared', None), layout)
        require(isinstance(windows, list) and len(windows) == 2, 'FDE and LSDA')
        print(hex(a), want, *[len(w[2]) for w in windows], 'sites', len(frame['sites']), flush=True)
        lines.append('\t'.join([f'{a:x}', HERE.name, 'equal', want, src['symbol']]))
    return '\n'.join(lines)+'\n'


def check_fields(doc, nd, t):
    code, fields = bytes.fromhex(doc['code']), doc['fields']
    earlier = json.loads((OLD/'records.json').read_bytes())[-1]
    require(doc['target'] == uc.SHA256 == U['SHA'] and len(code) == 4772 and
            sha(code) == earlier['raw_sha256'] and len(fields) == 59, 'simulator body')
    _, placed = R['place'](nd, A, code, fields, {})
    counts = Counter()
    lines = ['offset\tkind\tdestination\trole']
    for field, op in zip(fields, placed, strict=True):
        off, kind, add, desc = field
        va = op['destination']
        if desc[0] == 'call':
            counts['code'] += 1
            if kind == 9:
                target = nd.i.got[va]
                if desc[1] == 'memcpy':
                    require(target == 'import:memcpy', 'memcpy slot')
                else:
                    require(isinstance(target, int) and t.slots[va] == hex(target), 'slot')
            else:
                require(kind == 4 and (va in t.fdes or desc[1] == '_Unwind_Resume'), 'call target')
            label = desc[1]
        else:
            require(op['content'] == R['N'].EQUAL and (kind, add) == (2, -4), 'data content')
            counts[desc[0]] += 1
            label = nd.show(va)
        lines.append('\t'.join(map(str, [off, kind, hex(va), label])))
    require(counts == {'code': 47, 'bytes': 7, 'obj': 5}, 'field kinds')
    print('simulator', len(code), 'bytes', len(code)-4*len(fields), 'fixed',
          sum(b == c for b, c in zip(code, t.body(A, len(code)), strict=True)), 'raw', dict(counts), flush=True)
    return '\n'.join(lines)+'\n'


def run(folder=None):
    t, nd = uc.load_target(), R['N'].Node(R['E'].Image())
    saved = lzma.decompress(ARCHIVE.read_bytes())
    if folder:
        require(encoded(capture(folder, t)) == saved, 'compiled records')
    doc = json.loads(saved)
    print('node #115', uc.SHA256, sha(saved), flush=True)
    for name, rows in [('results', check_frames(t, doc['source'])), ('simulation', check_fields(doc, nd, t))]:
        require(rows == (HERE/(name+'.tsv')).read_text(), name)


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
