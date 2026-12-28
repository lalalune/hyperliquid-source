"""RE-001 #3914. Check the actual payloads of 16 indented JSON quorum writers."""
from collections import Counter, defaultdict
import json
import lzma
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-fields-115/state.py'))
V, R, F, T, C, uc, encoded, require = (S[k] for k in ('V', 'R', 'F', 'T', 'C', 'uc', 'encoded', 'require'))
ARCHIVE = HERE/'quorum.json.xz'
USER = {0x2899ed0: 0x2920320, 0x3677060: 0x44d3d10, 0x5364df0: 0x5afcc70}
DEST = {0x28996c0: 0x2922440, 0x3677450: 0x44d5f70, 0x5364a00: 0x5afebd0}
HASH = {0x2899ab0: 0x2630fd0, 0x289a6c0: 0x2630fd0, 0x3676c40: 0x3ee7590, 0x53655e0: 0x4e1c140}
ACTION = {0x28992c0: 0x28f20d0, 0x3677840: 0x46b9320, 0x53651e0: 0x53bda70}
UNIT = {0x289a2c0: None, 0x3677c40: None, 0x5365a00: None}
ALL = USER | DEST | HASH | ACTION | UNIT
SCOPE = {
    'lib14': sorted((USER | DEST | HASH | UNIT).keys() | set(HASH.values()) |
                    {0x2920320, 0x2922440, 0x44d3d10, 0x44d5f70}),
    'qf3': [0x5afcc70, 0x5afebd0],
    'qr16': sorted(ACTION),
    'qnew320': [0x28f20d0],
}


def normalize(d):
    T['normalize'](d)
    if d[0] == 'call' and ('DepositVote' in d[1] or 'WithdrawalVote' in d[1]):
        d[1] = '?'


def capture(folder, nd, t, tag, *, group=None):
    defs = C['Definitions'](folder, tag)
    core = C['Definitions'](folder, 'lib14') if tag == 'qr16' else None
    objects = {o.data: o for o, _, _ in defs.positions}
    copies, methods = defaultdict(set), {}

    def follow(build, key, raw, sym, fields):
        o = objects[raw.data]
        edges = []
        for off, kind, add, d in fields:
            if d[0] != 'call':
                continue
            k, idx, delta = o.relocations(sym[3])[sym[4]+off]
            require((k, delta) == (kind, add) and add == -4, 'call relocation')
            symbol = o.text(o.syms[idx][0])
            if symbol == 'memcpy':
                name, pos = symbol, None
            elif core and 'panic_const' in symbol:
                require(not o.syms[idx][2] and 'overflow' in symbol, 'external overflow')
                entry, = core.names[symbol]
                name, pos = C['short'](symbol), (*entry, core.positions[entry][0])
            else:
                name, pos = defs.resolve(o, idx)
            name = T['short'](name)
            require(d[1] in (name, '?'), 'symbol')
            digest = None
            if pos:
                helper = C['helper'](*pos)
                digest = F['sha'](encoded(helper))
                methods[digest] = helper
            edges.append((off, name, digest))
        copies[key].add(tuple(edges))

    if group is None:
        group = SCOPE[tag]
    p = F['extract'](folder, nd, t, follow, selection={tag: group}, extra=group, normalize=normalize)
    return dict(parent=p, copies={k: sorted(v) for k, v in copies.items()}, helpers=methods)


def endpoint(t, nd, a, op, field, symbol):
    off = field[0]
    addr = op['destination']
    if symbol == 'memcpy':
        require(field[1:3] == [9, -4] and addr == 0x64df508 and
                t.body(a+off-3, 3).hex() in ('488b1d', '488b2d', '4c8b25', '4c8b35') and
                nd.i.got[addr] == 'import:memcpy', 'copy import')
        return 'import', addr
    if (a, off) == (0x28f20d0, 2173):
        require(field[1:3] == [9, -4] and t.body(a+off-2, 2).hex() == 'ff25' and
                addr == 0x64e13c8 and t.slots[addr] == hex(nd.i.got[addr]), 'error tail')
        return 'indirect-tail', nd.i.got[addr]
    return C['destination'](t, nd.i, a, op, field)


def compare(t, dest, h):
    try:
        return C['compare'](t, dest, h)
    except ValueError as e:
        node = F['V']['frame'](t.frame(dest))
        require(str(e) == 'callee frame' and len(h['code']) == 796 and
                h['unwind'] == dict(node, cfa=node['cfa']+'00000000'), 'unexpected frame')
        return 'padding', []


def calls(nd, t, a, group, key, f, used):
    _, places = R['place'](nd, a, bytes.fromhex(f['code']), f['fields'], {})
    pairs = [(x, op) for x, op in zip(f['fields'], places, strict=True) if x[3][0] == 'call']
    edges = group['copies'][key]
    require(len(edges) == (2 if a in USER or a in DEST else 1), 'copy count')
    for (field, op), alternatives in zip(pairs, zip(*edges, strict=True), strict=True):
        off, _, _, desc = field
        results = set()
        for pos, name, digest in alternatives:
            require(pos == off and desc[1] in ('?', name), 'call site')
            form, dest = endpoint(t, nd, a, op, field, name)
            if digest is None:
                require(form == 'import', 'unknown external')
                status, diff, size = 'import', [], 0
            else:
                used.add(digest)
                h = group['helpers'][digest]
                status, diff = compare(t, dest, h)
                size = len(h['code'])//2
            results.add((form, hex(dest), status, size, tuple(diff)))
        if len(results) != 1:
            require(a in USER | DEST and off == 423, 'different callees')
        for form, addr, status, size, diff in sorted(results):
            yield [hex(a), off, form, addr, status, size, ','.join(map(str, diff)) or '-']


def link(t, nd, a, entries):
    tag, group, key, f, data = entries[a]
    # A zero-based action discriminant has a spare value at 134. For the
    # other three specializations the node tests 1 at byte or dword width.
    compare_bytes = ('813f860000007554' if a in ACTION else
                     '833f017554' if a in USER | DEST else '803f017554')
    require(t.body(a+17, len(compare_bytes)//2).hex() == compare_bytes, 'variant test')
    if a in UNIT:
        require(all(any(role in name for role in ('memcpy', 'reserve', 'format_escaped_str_contents',
                                                   'panic_const')) for _, name, _ in group['copies'][key][0]),
                'unit payload')
        return 'unit'
    off = 469 if a in HASH else 435 if a in ACTION else 423
    dest = V['instruction'](t, a, f, off)
    require(dest == ALL[a], 'payload destination')
    options = [next((name, group['helpers'][h]) for at, name, h in edge if at == off)
               for edge in group['copies'][key]]
    if a in ACTION:
        (name, child), = options
        require('VoteGlobalAction' in name and len(child['code']) == 2*7647 and
                compare(t, dest, child)[0] == 'extent', 'action variant')
        return 'action'
    _, _, _, inner, placed = entries[dest]
    if a in HASH:
        (name, child), = options
        require('serialize_raw' in name and child['code'] == inner['code'] and
                nd.i.read(placed[126], 2) == b'0x', 'hex variant')
        return 'digest'
    wide = len(inner['code']) == 1414
    first, second = (87, 222) if wide else (81, 212)
    field = 'user' if a in USER else 'destination'
    require(nd.i.read(placed[first], len(field)) == field.encode() and nd.i.read(placed[second], 3) == b'usd',
            'payload labels')
    expected = 'DepositVote' if field == 'user' else 'WithdrawalVote'
    require({v for name, _ in options for v in ('DepositVote', 'WithdrawalVote') if v in name} ==
            {'DepositVote', 'WithdrawalVote'}, 'two possible payload types')
    for name, child in options:
        verdict, _ = compare(t, dest, child)
        if wide:
            require(verdict == ('match' if expected in name else 'body') and
                    (child['code'] == inner['code']) == (expected in name), 'typed edge')
        else:
            require(verdict == 'extent', 'short writer')
    return field


def check(doc, nd, t):
    totals = [Counter(), Counter()]
    records, entries = [], {}
    sites, results = [], Counter()
    inventory = F['candidates']()
    require(doc.keys() == SCOPE.keys(), 'builds')
    for tag, addresses in SCOPE.items():
        group = doc[tag]
        p = group['parent']
        require(group['copies'].keys() == p['functions'].keys(), 'callers')
        methods, used = group['helpers'], set()
        require(all(F['sha'](encoded(h)) == k for k, h in methods.items()), 'helpers')
        for a, key, f, stats, data in V['check_group'](p, nd, t, tag, addresses):
            if a in ALL:
                require(len(data) == int(inventory[a]['not_recorded']), 'inventory')
                require([bytes.fromhex(d[1]) for _, _, _, d in f['fields'] if d[0] == 'bytes']
                        == [b'N', b'Q'], 'variant names')
            totals[int(a not in ALL)].update(stats)
            entries[a] = (tag, group, key, f, data)
            records.append([hex(a), tag, stats['size'], stats['fixed'], stats['raw'], len(data),
                            stats['call'], stats['sites'], key])
            for row in calls(nd, t, a, group, key, f, used):
                results[row[4]] += 1
                sites.append(row)
        require(used == methods.keys(), 'unused records')
    for row in records:
        a = int(row[0], 16)
        row.extend([link(t, nd, a, entries), hex(ALL[a]) if ALL[a] else '-'] if a in ALL else ['inner', '-'])
    print('node #115', uc.SHA256)
    print('16 outer', dict(sorted(totals[0].items())))
    print('10 payloads', dict(sorted(totals[1].items())))
    print('call comparisons', dict(sorted(results.items())))
    def table(header, lines):
        return '\n'.join([header]+['\t'.join(map(str, r)) for r in sorted(lines)])+'\n'
    return {'quorum.tsv': table('start\tbuild\tsize\tfixed\traw\tdata\tcalls\tsites\tkey\trole\tpayload', records),
            'quorum-edges.tsv': table('start\toffset\tform\tdestination\tverdict\tsize\tdifferences', sites)}


if __name__ == '__main__':
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    doc = json.loads(lzma.decompress(ARCHIVE.read_bytes()))
    if len(sys.argv) == 2:
        for tag in SCOPE:
            require(encoded(capture(Path(sys.argv[1]), nd, t, tag)) == encoded(doc[tag]), 'fresh '+tag)
    for name, text in check(doc, nd, t).items():
        require((HERE/name).read_text() == text, name)
