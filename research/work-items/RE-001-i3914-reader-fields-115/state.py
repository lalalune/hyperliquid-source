"""RE-001 #3914. Eight state readers, including an equal-code name counterexample."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE/'values.py'))
F, T, R, E, C, uc, require, encoded = (V[k] for k in ('F', 'T', 'R', 'E', 'C', 'uc', 'require', 'encoded'))
TRACKERS = (0x1e68620, 0x1f89dd0)
SCOPE = TRACKERS + (0x1eaa1c0, 0x1eed360, 0x1f45980, 0x1f74a20, 0x289ae20, 0x3678c30)
ARCHIVE = HERE/'state.json.xz'


def normalize(d):
    T['normalize'](d)
    if d[0] == 'call' and any('..'+name+'$C$' in d[1] for name in ('AbciDigest', 'L1Hash')):
        # Preserve both named alternatives and their bodies in the edge records.
        d[1] = '?'


def method(o, section, start, size):
    h = C['helper'](o, section, start, size)
    if size == 25:
        kind, idx, add = o.relocations(section)[start+14]
        _, _, sec, off, _ = o.syms[idx]
        require(sec and (kind, add) == (2, -4), 'Expected::fmt relocation')
        n = int.from_bytes(o.section(section)[start+19:start+23], 'little')
        h['name'] = o.section(sec)[off:off+n].decode('ascii')
    return h


def parents(folder, nd, t, follow=None):
    return F['extract'](folder, nd, t, follow, selection={'named': SCOPE}, method=method, normalize=normalize)


def capture(folder, nd, t):
    doc = parents(folder, nd, t)
    calls = E['extract'](folder, doc, nd, t, tracker=dict(T, extract=parents, callee=C['helper']))
    return dict(parent=doc, calls=calls, controls={k: original(folder, k, nd) for k in ('abcj', 'abcr')})


def original(folder, tag, nd):
    files = {p.name: p.read_bytes() for p in sorted((folder/(tag+'.objects')).glob('*.o'))}
    built = R['Built'](files.items())
    controls = []
    for obj, sym in built.size[4309]:
        if all(R['same_code'](nd.i, a, *built.spans(obj, sym)) for a in TRACKERS):
            code, fields = built.function(obj, sym)
            frame = F['V']['frame'](uc.Object(files[obj.name]).frame(sym[3], sym[4]))
            for _, _, _, d in fields:
                T['normalize'](d)
            controls.append(dict(code=code.hex(), fields=fields, unwind=frame))
    return sorted(controls, key=encoded)


def check(doc, nd, t):
    p = doc['parent']
    inventory, past = F['candidates'](), F['history']()
    rows = ['start\tbytes\tfixed\traw\tdata\tcalls\tmethods\tsites\tobject']
    totals = Counter()
    for a, key, f, stats, data in V['check_group'](p, nd, t, 'named', SCOPE):
        unrecorded = sum(c == 'not recorded in the evidence' for c in past[hex(a)].values())
        require(data.keys() == past[hex(a)].keys() and unrecorded == int(inventory[a]['not_recorded']) and
                stats['size'] == int(inventory[a]['bytes']), 'inventory')
        totals.update(stats)
        totals['unrecorded'] += unrecorded
        methods(nd, t, a, f, data)
        rows.append('\t'.join(map(str, (hex(a), stats['size'], stats['fixed'], stats['raw'],
                                        len(data), stats['call'], stats['methods'], stats['sites'], key))))
        if a in TRACKERS:
            require(data[2628] == 0x6422998, 'expected name')
            controls(doc['controls'], nd, t, a, f, doc['calls']['copies'][key])
    print(len(rows)-1, 'readers', len(p['functions']), 'objects', dict(sorted(totals.items())))
    edges = E['check'](nd, t, p, doc['calls'], tracker=T, expected=totals['call'])
    return '\n'.join(rows)+'\n', edges


def methods(nd, t, a, f, data, label=None):
    labels = []
    for off, _, _, d in f['fields']:
        if d[0] != 'obj':
            continue
        for delta, sub in d[2]:
            if sub[0] != 'fn' or sub[2] != 25:
                continue
            addr = nd.i.relative(data[off]+delta)
            code = t.body(addr, 25)
            require(delta == 24 and sub[5]['fields'] == [[14, 2, -4]] and
                    code[11:14].hex() == '488d35' and code[18] == 186, 'fmt operand')
            va = addr+18+int.from_bytes(code[14:18], 'little', signed=True)
            n = int.from_bytes(code[19:23], 'little')
            require(sub[5]['name'].encode() == nd.i.read(va, n), 'fmt literal')
            labels.append(sub[5]['name'])
    expected = 'struct RawSignatureTracker' if a in TRACKERS else 'struct ValueState'
    require(labels == ([] if a in SCOPE[-2:] else [label or expected]), 'visitor name')


def controls(groups, nd, t, a, f, copies):
    require(groups.keys() == {'abcj', 'abcr'} and groups['abcj'] == groups['abcr'] and
            len(groups['abcj']) == 2, 'original and serde rename')
    offsets = [2088, 2099, 2357, 4028, 4252]
    candidates = {}
    for edges in copies:
        selected = [(off, name, digest) for off, name, digest in edges if off in offsets]
        require([off for off, _, _ in selected] == offsets, 'digest call positions')
        ty, = [k for k in ('AbciDigest', 'L1Hash') if all('..'+k+'$C$' in name for _, name, _ in selected)]
        candidates[ty] = [digest for _, _, digest in selected]
    require(len(copies) == len(candidates) == 2 and all(candidates['L1Hash']) and
            candidates['L1Hash'] == candidates['AbciDigest'], 'indistinguishable helpers')
    types = set()
    for old in groups['abcj']:
        require(old['code'] == f['code'] and old['unwind'] == f['unwind'] and
                [x[:3] for x in old['fields']] == [x[:3] for x in f['fields']], 'control instructions')
        names = [d[1] for off, _, _, d in old['fields'] if off in offsets]
        ty, = [ty for ty in ('AbciDigest', 'L1Hash') if all('..'+ty+'$C$' in name for name in names)]
        types.add(ty)
        require([off for off, _, _, d in f['fields'] if off in offsets and d == ['call', '?']] == offsets, 'aliases')
        for off, _, _, desc in old['fields']:
            if off in (2628, 2806, 3165):
                require(bytes.fromhex(desc[2][0][1][1]) == b'struct VoteTrackerInner with 3 elements',
                        'control name')
        try:
            T['compare'](nd, t, a, old)
        except SystemExit as exc:
            require(f'{a:#x}+2628: differs (word at +8)' in str(exc) and 'RawSignatureTracker' in str(exc),
                    'control reason')
        else:
            raise ValueError('old name accepted')
    require(types == {'AbciDigest', 'L1Hash'}, 'digest controls')
    print(hex(a), 'original and serde rename rejected at +2628 for both digest types')


def trace(nd, t, json_reader, packed, insert, tag):
    md = F['capstone'].Cs(F['capstone'].CS_ARCH_X86, F['capstone'].CS_MODE_64)
    paths = []

    def path(start, *offsets):
        a = start
        for off in offsets:
            n = t.fdes[a]['end']-a
            code = t.body(a, n)
            ins = list(md.disasm_lite(code, a))
            require(sum(i[1] for i in ins) == n and any(i[:3] == (a+off-1, 5, 'call') for i in ins)
                    and code[off-1] == 232, 'direct call')
            dest = a+off+4+int.from_bytes(code[off:off+4], 'little', signed=True)
            require(dest in t.fdes, 'callee start')
            paths.append([tag, hex(a), n, off, code[off-1:off+4].hex(), hex(dest)])
            a = dest
        return a

    json_rows = path(json_reader, 1709, 242)
    require(json_rows == path(json_reader, 942, 242), 'sequence and map')
    json_key = path(json_rows, 200, 376)
    require(path(json_key, 750) == path(json_key, 945), 'JSON quorum')
    packed_rows = path(packed, 4562, 310)
    packed_key = path(packed_rows, 385)
    shared = path(json_rows, 438)
    require(shared == path(packed_rows, 687), 'different row insertions')
    inner = path(shared, 197, 214)
    require(inner == path(insert, 4182, 416, 236), 'different map helpers')
    value = path(packed_key, 1181, 107)
    require(value == path(packed_key, 871, 107) and t.fdes[value]['end']-value == 328, 'packed quorum')
    code = t.body(value, 328)
    require(code[153:156].hex() == '488d15' and code[163] == 185, 'name load')
    address = value+160+int.from_bytes(code[156:160], 'little', signed=True)
    size = int.from_bytes(code[164:168], 'little')
    require(nd.i.read(address, size) == tag.encode(), 'digest name')
    print(tag, 'keys', hex(json_key), hex(packed_key), 'shared', hex(shared), hex(inner),
          'literal', hex(address))
    return paths


PAIRS = ((0x1e68620, 0x17c5510, 0x28b2f10, 'AbciDigest'),
         (0x1f89dd0, 0x17c1b80, 0x28aeac0, 'L1Hash'))


def routes(nd, t):
    rows = ['label\tstart\tbytes\tfield\tcall_hex\tdestination']
    for i, pair in enumerate(PAIRS):
        paths = trace(nd, t, *pair)
        rows.extend('\t'.join(map(str, p)) for p in paths)
        for j, cause in enumerate(('different row insertions', 'different row insertions',
                                   'different map helpers', 'digest name')):
            wrong = list(pair)
            wrong[j] = PAIRS[1-i][j]
            try:
                trace(nd, t, *wrong)
            except ValueError as e:
                require(str(e) == cause, 'unexpected rejection')
            else:
                raise ValueError('accepted crossed paths')
    print('8 crossed paths rejected')
    return '\n'.join(rows)+'\n'


if __name__ == '__main__':
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    blob = lzma.decompress(ARCHIVE.read_bytes())
    if len(sys.argv) == 2:
        require(encoded(capture(Path(sys.argv[1]), nd, t)) == blob, 'fresh records')
    rows, edges = check(json.loads(blob), nd, t)
    require(rows == (HERE/'state.tsv').read_text(), 'state records')
    require(edges == (HERE/'state-edges.tsv').read_text(), 'state calls')
    require(routes(nd, t) == (HERE/'state-paths.tsv').read_text(), 'state paths')
