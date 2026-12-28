"""RE-001 #3914. Follow JSON VoteGlobalAction and MessagePack time row references."""
from pathlib import Path
import json
import lzma
import runpy
import sys

HERE = Path(__file__).resolve().parent
K = runpy.run_path(str(HERE/'keys.py'))
S, F, T, R, E, C, uc, V, require, encoded = (K[k] for k in
    ('S', 'F', 'T', 'R', 'E', 'C', 'uc', 'V', 'require', 'encoded'))
ARCHIVE = HERE/'nested.json.xz'
JSON = (0x1f38bd0, 0x1f551f0, 0x289be20, 0x3678140)
ACTION = 0x2943460
TIME = 0x30cbcf0
BUILDS = ('keyd', 'tvi', 'timewrap', 'timewrapio', 'signerio')

# Offsets are rel32 operands. Each path starts with the compiled definition
# selected by the previous operand, even when several bodies have identical text.
ROUTES = {
    TIME: {518: (0x3389430, '7NoVoter'), 2484: (0x3389430, '7NoVoter'),
           719: (0x32a3c40, '7Address'), 952: (0x32a3c40, '7Address'),
           3732: (0x30273d0, 'drop_in_place'), 5240: (0x301bf70, 'drop_in_place'),
           5258: (0x301bf70, 'drop_in_place'), 5296: (0x301bf70, 'drop_in_place')},
    0x3389430: {310: (0x37312e0, 'MapAccess'), 484: (0x377cbc0, 'SeqAccess')},
    0x32a3c40: {310: (0x375a7c0, 'MapAccess'), 484: (0x376d850, 'SeqAccess')},
    0x377cbc0: {95: (0x3280750, 'TupleVisitor')},
    0x376d850: {178: (0x335f9d0, 'TupleVisitor'), 315: (0x3cc5490, 'from_unique_rows')},
    0x3280750: {305: (0x2f3a020, 'NoVoter'), 1476: (0x37e84e0, 'visit_bytes'),
                1559: (0x3855020, 'visit_str'), 1581: (0x37e84e0, 'visit_bytes')},
    0x335f9d0: {499: (0x32e36c0, 'deserialize_check_len'),
                **{off: (0x30273d0, 'drop_in_place') for off in (2646, 3074, 3096, 3121)}},
}
RESIDUAL = {0x37312e0, 0x3cc5490}
INNER = {a for calls in ROUTES.values() for a, _ in calls.values()} - RESIDUAL


def routes(tag):
    for a, calls in ROUTES.items():
        if tag == 'tvi' and a == 0x335f9d0:
            continue
        for off, (dest, token) in calls.items():
            yield a, off, dest, token.replace('7Address', '7CSigner') if tag == 'signerio' else token


def capture(folder, nd, t, tag):
    if tag == 'keyd':
        return K['readers'](folder, nd, t, tag, JSON+(ACTION,))
    defs = C['Definitions'](folder, tag)
    objs = {o.data: o for o, _, _ in defs.positions}
    bindings = {}
    links = []

    def follow(build, key, raw, sym, fields):
        require('ValueState' in sym[0] and '4Time' in sym[0] and not links, 'time root')
        positions = {TIME: (objs[raw.data], *sym[3:6])}
        for a, off, dest, _ in routes(tag):
            obj, sec, begin, size = positions[a]
            kind, idx, add = obj.relocations(sec)[begin+off]
            name, child = defs.resolve(obj, idx)
            require(0 < off <= size-4 and (kind, add) == (4, -4) and child, 'direct call')
            require(positions.setdefault(dest, child) == child, 'inconsistent definition')
            links.append([name, C['helper'](*child)])
        for a in INNER & positions.keys():
            obj, sec, start, size = positions[a]
            bindings[a] = (obj.data, sec, start, size)

    ty = '7CSigner' if tag == 'signerio' else '7Address'
    root, = [(o.data, sec, start, n) for (o, sec, start), (n, names) in defs.positions.items()
             if n == 5464 and any(all(tok in name for tok in ('ValueState', ty, '7NoVoter', '4Time'))
                                  for name in names)]

    def parents(directory, node, target, callback=None):
        return F['extract'](directory, node, target, callback, selection={tag: (TIME,)}, extra=(TIME,),
                            method=S['method'], normalize=S['normalize'], bindings={TIME: root})

    parent = parents(folder, nd, t, follow)
    calls = E['extract'](folder, parent, nd, t, tracker=dict(T, extract=parents, callee=C['helper']))
    group = dict(parent=parent, calls=calls, links=links)
    if tag in ('timewrap', 'timewrapio'):
        obj, sec, start, size = bindings[0x375a7c0]
        kind, idx, add = objs[obj].relocations(sec)[start+243]
        _, _, target, offset, _ = objs[obj].syms[idx]
        require((kind, add) == (2, -4) and target, 'map key reference')
        group['map_key'] = objs[obj].section(target)[offset:offset+7].decode()
    if tag == 'signerio':
        group['inner'] = F['extract'](folder, nd, t, selection={tag: INNER}, extra=INNER,
                                      normalize=S['normalize'], bindings=bindings)
    return group


def bare(f):
    return dict(code=f['code'], unwind=f['unwind'], fields=[x[:3] for x in f['fields']])


def callee(group, a, off):
    key = group['parent']['matches'][hex(a)]['key']
    edges, = group['calls']['copies'][key]
    (name, digest), = [(n, d) for pos, n, d in edges if pos == off]
    return name, group['calls']['helpers'][digest]


def action(nd, t, group, functions):
    for a, offsets, dest, tokens in (
        (JSON[0], (619, 1014), JSON[2], ('QuorumStatus', 'VoteGlobalAction')),
        (JSON[0], (836, 1582), 0x2d97000, ('L1Map', 'VoteGlobalAction', 'ValueState')),
        (JSON[1], (683, 1565), 0x2d71b70, ('L1Map', 'Addressu')),
        (JSON[1], (783, 1033), 0x2d7c2b0, ('L1Map', 'Validatoru')),
        (JSON[2], (356,), ACTION, ('VoteGlobalAction', 'Visitor')),
        (JSON[3], (356,), 0x4730610, ('VoteGlobalAction', 'Visitor')),
    ):
        name, h = callee(group, a, offsets[0])
        for off in offsets:
            require(V['instruction'](t, a, functions[a], off) == dest and
                    callee(group, a, off) == (name, h) and all(tok in name for tok in tokens), 'JSON route')
        if dest in functions:
            require(h == bare(functions[dest]), 'resolved definition')
        elif dest == 0x4730610:
            f = functions[ACTION]
            frame = C['V']['frame'](t.frame(dest))
            require(bare(f) == h and frame == dict(h['unwind'], cfa=h['unwind']['cfa']+'00000000'),
                    'action CFA padding')
            # Validate the data independently of the rejected frame.
            code = bytes.fromhex(f['code'])
            _, placed = R['place'](nd, dest, code, f['fields'], {})
            require(F['compare_tables'](code, f['fields'], placed) == (228, 0) and
                    sum(p['content'] == R['N'].EQUAL for p in placed) == 43, 'second action data')
            print(hex(dest), '43 data fields, 228 entries, unwind differs by four CFA bytes')
        else:
            require(C['compare'](t, dest, h) == ('extent', []), 'JSON map residual')
            print(hex(dest), 'map', len(h['code'])//2, 'vs', t.fdes[dest]['end']-dest)


def trace(nd, t, tag, group, functions, lines):
    records = {TIME: bare(functions[TIME])}
    no_voter = t.body(0x37312e0+89, 15)
    require(no_voter[:3] == bytes.fromhex('488d15') and
            0x37312e0+96+int.from_bytes(no_voter[3:7], 'little', signed=True) == 0x7c8a90 and
            no_voter[7:] == bytes.fromhex('4889e7b907000000') and
            nd.i.read(0x7c8a90, 7) == b'NoVoter', 'NoVoter literal')
    sizes = {0x37312e0: (434, 426), 0x3cc5490: (447, 444)}
    if tag == 'tvi':
        sizes.update({0x375a7c0: (1224, 802), 0x335f9d0: (2716, 3139)})
    if tag == 'timewrap':
        sizes[0x2f3a020] = (455, 484)
    for (a, off, dest, token), (name, h) in zip(routes(tag), group['links'], strict=True):
        require(V['instruction'](t, a, records[a], off) == dest and token in name, 'time route')
        require(records.setdefault(dest, h) == h, 'duplicate target')
        if a == TIME:
            require(callee(group, a, off) == (name, h), 'outer call')
        if dest in functions:
            require(bare(functions[dest]) == h, 'inner definition')
        built, target = len(h['code'])//2, t.fdes[dest]['end']-dest
        result, diff = C['compare'](t, dest, h)
        if dest in sizes:
            require(result == 'extent' and (built, target) == sizes[dest], 'time extent')
        elif tag == 'timewrap' and dest in (0x30273d0, 0x301bf70):
            require(result == 'body' and diff == [built-30, built-29], 'drop control')
        else:
            require(result == 'match', 'time helper')
        if dest == 0x375a7c0 and tag in ('timewrap', 'timewrapio'):
            require(group['map_key'] == 'Address' and [243, 2, -4] in h['fields'] and
                    nd.i.read(0x7c957b, 7) == b'CSigner', 'key control')
            result = 'key-literal'
        lines.append([tag, hex(a), off, hex(dest), token, built, target, result, ','.join(map(str, diff)) or '-'])
    return records


def check(doc, nd, t):
    require(doc.keys() == set(BUILDS), 'builds')
    rows, edges, links, paths = [], [], [], {}
    inventory = F['candidates']()
    for tag in BUILDS:
        group = doc[tag]
        scope = JSON+(ACTION,) if tag == 'keyd' else (TIME,)
        calls = 0
        functions = {}
        for part, addrs in [('parent', scope)] + ([('inner', INNER)] if tag == 'signerio' else []):
            for a, key, f, st, data in V['check_group'](group[part], nd, t, tag, addrs):
                functions[a] = f
                role = 'helper'
                if part == 'parent':
                    calls += st['call']
                    if a != ACTION:
                        role = 'owned' if tag in ('keyd', 'signerio') else 'control'
                        require(len(data) == int(inventory[a]['not_recorded']), 'data count')
                if a in JSON[:2]:
                    S['methods'](nd, t, a, f, data, 'struct UniqueKeyState' if a == JSON[0] else None)
                if a == JSON[0]:
                    require(data[252] == 0x5d1850 and st['table_entries'] == 4, 'key table')
                if a == 0x375a7c0:
                    require(data == {243: 0x7c957b, 315: 0x459f78, 726: 0x79dce8} and
                            nd.i.read(data[315], 4) == b'Time', 'signer map')
                rows.append([tag, role, hex(a), st['size'], st['fixed'], st['raw'], len(data),
                             st['call'], st['table_entries'], st['sites'], key])
        require(calls == (313 if tag == 'keyd' else 53), 'parent calls')
        table = E['check'](nd, t, group['parent'], group['calls'], tracker=T, expected=calls)
        header, *body = table.splitlines()
        if not edges:
            edges.append('build\t'+header)
        edges.extend(tag+'\t'+row for row in body)
        if tag == 'keyd':
            action(nd, t, group, functions)
        else:
            paths[tag] = trace(nd, t, tag, group, functions, links)
    require(all(p[TIME] == paths['signerio'][TIME] for p in paths.values()), 'same outer reader')
    require(paths['timewrapio'][0x375a7c0] == paths['signerio'][0x375a7c0], 'same map code')
    print('owned', sum(r[1] == 'owned' for r in rows), 'data', sum(r[6] for r in rows if r[1] == 'owned'))

    def tsv(header, records):
        return header.replace(' ', '\t')+'\n'+''.join('\t'.join(map(str, row))+'\n' for row in records)

    return {'nested.tsv': tsv('build role start bytes fixed raw data calls entries sites object', rows),
            'nested-edges.tsv': '\n'.join(edges)+'\n',
            'nested-time.tsv': tsv('build start offset destination token compiled target result diff', links)}


if __name__ == '__main__':
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(ARCHIVE.read_bytes()))
    if len(sys.argv) == 2:
        for tag in BUILDS:
            require(encoded(capture(Path(sys.argv[1]), nd, t, tag)) == encoded(doc[tag]), 'fresh '+tag)
    for name, data in check(doc, nd, t).items():
        require((HERE/name).read_text() == data, name)
