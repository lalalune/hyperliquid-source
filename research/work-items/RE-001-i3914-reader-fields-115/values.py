"""RE-001 #3914. Resolve the second map in five ValueState decoders and one control."""
from collections import Counter
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE/'votes.py'))
T, F, R, C, uc, require, encoded, sha = (Q[k] for k in ('T', 'F', 'R', 'C', 'uc', 'require', 'encoded', 'sha'))
E = runpy.run_path(str(HERE/'edges.py'))
OWNED = (0x1ab4fb0, 0x1c1d0b0, 0x333a320, 0x49e6630, 0x4a5f2b0)
CONTROL = 0x198fa70
EXTRA = {
    'wrapped': (0x1b66020, 0x4a41290, 0x1a03ff0, 0x4981a70, 0x26fa180, 0x4ef72c0,
                0x1b10970, 0x17bf4a0, 0x1adafa0, 0x4c0d500),
    'wrappedio': (0x32b9910, 0x2f660a0, 0x322e070),
}
ARCHIVE = HERE/'values.json.xz'


def capture(folder, nd, t, build):
    defs = C['Definitions'](folder, build)
    objects = {o.data: o for o, _, _ in defs.positions}
    paths = {}

    def follow(tag, key, raw, sym, fields):
        if sym[5] == 5460:
            return
        obj = objects[raw.data]
        root = (obj, sym[3], sym[4], sym[5])
        require(root[-1] in (5464, 5526) and 'ValueState' in sym[0], 'outer reader')

        def edge(pos, off):
            o, sec, begin, size = pos
            kind, idx, add = o.relocations(sec)[begin+off]
            name, child = defs.resolve(o, idx)
            require(child and (kind, add) == (4, -4) and 0 < off <= size-4, 'direct reference')
            return name, child

        first, repeat = (518, 2484) if root[-1] == 5464 else (523, 2497)
        name, rows = edge(root, first)
        require(rows == edge(root, repeat)[1], 'both hvs reads')
        ty, = [k for k in ('4Useru', '10CValidatoru') if k in name]
        require(ty in sym[0], 'row and reader type')
        offsets = [first, 484, 279] + ([534, 1436] if ty == '4Useru' else [476])
        links = []
        pos = root
        for off in offsets:
            name, pos = edge(pos, off)
            links.append([off, name, C['helper'](*pos)])
            if off == 279:
                require('TupleVisitor' in name and ty in name, 'row tuple')
                unit_name, unit = edge(pos, 1265 if ty == '4Useru' else 645)
                require('UnitVisitor' in unit_name, 'unit')
        path = dict(links=links, ty=ty, unit=C['helper'](*unit))
        require(paths.setdefault(key, path) == path, 'row candidates')

    def parents(directory, node, target, callback=None):
        return F['extract'](directory, node, target, callback, selection={build: OWNED},
                            normalize=Q['normalize'])

    parent = parents(folder, nd, t, follow)
    control = F['extract'](folder, nd, t, follow, selection={build: [CONTROL]}, extra=[CONTROL],
                           normalize=Q['normalize'])
    extra = F['extract'](folder, nd, t, selection={build: EXTRA[build]}, extra=EXTRA[build],
                         normalize=Q['normalize'])
    data = E['extract'](folder, parent, nd, t, tracker=dict(T, extract=parents, callee=C['helper']))
    return dict(parent=parent, control=control, extra=extra, calls=data, paths=paths)


def check_group(doc, nd, t, build, addresses):
    functions, matches = doc['functions'], doc['matches']
    require(doc['target_sha256'] == uc.SHA256 and matches.keys() == set(map(hex, addresses)), 'scope')
    require({r['key'] for r in matches.values()} == functions.keys() and
            all(sha(encoded(f)) == k for k, f in functions.items()), 'compiled records')
    for va, m in sorted(matches.items()):
        a = int(va, 16)
        require({b for b, _ in m['sources']} == {build}, 'build')
        f = functions[m['key']]
        stats, data = T['compare'](nd, t, a, f)
        yield a, m['key'], f, stats, data


def instruction(t, a, obj, off):
    require([off, 4, -4] in [v[:3] for v in obj['fields']] and
            bytes.fromhex(obj['code'])[off-1] == 232 and t.body(a+off-1, 1) == b'\xe8', 'branch')
    return a+off+4+int.from_bytes(t.body(a+off, 4), 'little', signed=True)


def trace(t, a, f, path, extra):
    ty = path['ty']
    result = []
    root = a
    for index, (off, name, h) in enumerate(path['links']):
        dest = instruction(t, a, f, off)
        if index == 0:
            require(dest == instruction(t, root, f, 2497 if root == CONTROL else 2484), 'second read')
        status, diff = C['compare'](t, dest, h)
        item = [hex(root), ty, hex(a), off, hex(dest), len(h['code'])//2,
                t.fdes[dest]['end']-dest, status]
        result.append(item)
        if status != 'match':
            if dest == 0x59b2f30 and status == 'extent':
                # Verify the next E8 independently, without assuming alignment
                # through the 855-byte body by analogy with the 859-byte build.
                md = F['capstone'].Cs(F['capstone'].CS_ARCH_X86, F['capstone'].CS_MODE_64)
                ins = list(md.disasm(t.body(dest, 855), dest))
                require(sum(i.size for i in ins) == 855 and
                        [(i.mnemonic, i.op_str) for i in ins if i.address == dest+278] ==
                        [('call', '0x4a41290')], 'independent tuple call')
            else:
                require(index == 2 and status == 'extent', 'unexpected path difference')
                break
        if index >= 2:
            require(dest in extra and extra[dest] == h, 'nested body')
        if index == 2:
            require('TupleVisitor' in name and ty in name, 'tuple type')
            unit_off = 1265 if ty == '4Useru' else 645
            unit = instruction(t, dest, h, unit_off)
            require(extra[unit] == path['unit'], 'unit definition')
            result.append([hex(root), ty, hex(dest), unit_off, hex(unit), 1740, 1740, 'unit'])
        a, f = dest, h
    return result


def check(doc, nd, t):
    require(doc.keys() == EXTRA.keys(), 'both builds')
    history, inputs = F['history'](), F['candidates']()
    rows = ['build\tstart\tbytes\tfixed\traw\tdata\tunrecorded\tmethods\tobject']
    paths = ['build\tstart\ttype\tcaller\toffset\tdestination\tcompiled\tnode\tstatus']
    tables = []
    print('node #115', uc.SHA256, sha(encoded(doc)))
    for build in EXTRA:
        blob = doc[build]
        total, nested = Counter(), Counter()
        extra = {}
        for a, key, f, stats, data in check_group(blob['extra'], nd, t, build, EXTRA[build]):
            extra[a] = dict(code=f['code'], fields=[x[:3] for x in f['fields']], unwind=f['unwind'])
            nested.update(stats)
        seen = set()
        for group, scope in [('parent', OWNED), ('control', [CONTROL])]:
            for a, key, f, stats, data in check_group(blob[group], nd, t, build, scope):
                if group == 'parent':
                    require(inputs[a]['not_recorded'] == '23' and data.keys() == history[hex(a)].keys()
                            and set(history[hex(a)].values()) == {'not recorded in the evidence'}, 'history')
                    total.update(stats)
                    rows.append('\t'.join(map(str, [build, hex(a), stats['size'], stats['fixed'], stats['raw'],
                                                    len(data), 23, stats['methods'], key])))
                if stats['size'] != 5460:
                    seen.add(key)
                    for row in trace(t, a, f, blob['paths'][key], extra):
                        paths.append('\t'.join(map(str, [build]+row)))
        require(blob['paths'].keys() == seen, 'path set')
        print(build, dict(sorted(total.items())), 'additional bodies', len(extra), nested['size'])
        tables.append(E['check'](nd, t, blob['parent'], blob['calls'], tracker=T, expected=265))
    return ['\n'.join(lines)+'\n' for lines in (rows, paths)] + tables


def controls(doc, nd, t):
    from copy import deepcopy

    normal = doc['wrapped']['extra']
    validator = doc['wrappedio']['extra']
    user_body = normal['functions'][normal['matches']['0x1b66020']['key']]
    cv_body = validator['functions'][validator['matches']['0x32b9910']['key']]
    for a, wrong in [(0x1b66020, cv_body), (0x32b9910, user_body)]:
        try:
            T['compare'](nd, t, a, wrong)
        except ValueError as exc:
            require(str(exc) == 'unwind', 'wrong extent control')
        else:
            raise ValueError('accepted opposite tuple')
    bad = deepcopy(cv_body)
    name, = [d for _, _, _, d in bad['fields'] if d == ['bytes', b'CValidator'.hex()]]
    name[1] = b'cValidator'.hex()
    try:
        T['compare'](nd, t, 0x32b9910, bad)
    except SystemExit as exc:
        require('differs (bytes)' in str(exc), str(exc))
    else:
        raise ValueError('accepted changed type')
    print('opposite tuple extents and changed CValidator literal rejected')


def run(folder=None):
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    raw = lzma.decompress(ARCHIVE.read_bytes())
    if folder is not None:
        require(encoded({b: capture(folder, nd, t, b) for b in EXTRA}) == raw, 'both builds')
    doc = json.loads(raw)
    names = ('values', 'value-paths', 'value-normal', 'value-pointer')
    for name, table in zip(names, check(doc, nd, t), strict=True):
        require(table == (HERE/(name+'.tsv')).read_text(), name)
    controls(doc, nd, t)


if __name__ == '__main__':
    run(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
