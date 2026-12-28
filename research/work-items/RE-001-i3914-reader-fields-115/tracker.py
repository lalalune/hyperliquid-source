"""RE-001 #3914. Follow the data and method pointers of tracker readers on node #115."""
from collections import Counter
from copy import deepcopy
import json
import lzma
from pathlib import Path
import re
import runpy
import sys

HERE = Path(__file__).resolve().parent
F = runpy.run_path(str(HERE/'verify.py'))
R, C, V, uc, require, encoded, sha = (F[k] for k in ('R', 'C', 'V', 'uc', 'require', 'encoded', 'sha'))
SCOPE = {
    'sig': (0x1f48870,),
    'sig2': (0x3f80c30, 0x3f82010, 0x3f83c50, 0x3f84de0, 0x3f86a60, 0x405be20),
    'p02': (0x17f5f80, 0x18777a0, 0x1a24370, 0x286a6b0, 0x288a160, 0x2bbbb20, 0x2f7b110,
            0x2ffec10, 0x335d760, 0x3669b70, 0x3bd2110, 0x4215150, 0x47cbfd0, 0x484be20,
            0x4a038d0, 0x4d68ab0, 0x535af40, 0x537f6e0),
    'agent': (0x2f94e10, 0x315a860, 0x4a92560),
    'seq': (0x180fd00, 0x1a59020, 0x47e7620),
    'owned': (0x1ed1180,),
    'agentjson': (0x40b9cd0,),
}
ARCHIVE = HERE/'trackers.json.xz'


def method(o, sec, start, n):
    code, fields = o.body(sec, start, n)
    if n != 60 or fields != ((0, 7), (40, 7), (51, 4)):
        return C['helper'](o, sec, start, n)
    rel = [[off-start, k, add] for off, (k, _, add) in sorted(o.relocations(sec).items())
           if start <= off < start+n]
    require(rel == [[3, 22, -4], [43, 22, -4], [51, 4, -4]], 'accessor fields')
    names = [o.text(o.syms[o.relocations(sec)[start+i][1]][0]) for i in (3, 43)]
    require(names[0] == names[1] and '11RandomState3new4KEYS' in names[0], 'accessor TLS')
    return dict(code=code.hex(), fields=rel, unwind=V['frame'](o.frame(sec, start)), tls=names[0])


def short(symbol):
    return re.sub(r'\.llvm\.\d+$', '', C['short'](symbol))


def normalize(d):
    if d[0] in ('call', 'fn'):
        d[1] = short(d[1])
    elif d[0] == 'obj':
        for _, field in d[2]:
            normalize(field)


def extract(directory, nd, t, follow=None):
    return F['extract'](directory, nd, t, follow, selection=SCOPE, method=method, normalize=normalize)


def tls(code, node, offset):
    # Accept only the actual GOTTPOFF register rewrites used by these readers.
    forms = {'4c8b25': '49c7c4', '488b1d': '48c7c3', '488b0d': '48c7c1', '48033d': '488dbf'}
    before = code[offset-3:offset].hex()
    require(before in forms and code[offset:offset+4] == bytes(4) and
            node[offset-3:offset].hex() == forms[before] and
            int.from_bytes(node[offset:offset+4], 'little', signed=True) == -1104, 'TLS rewrite')


def check_method(t, addr, record):
    if 'tls' not in record:
        require(C['compare'](t, addr, record) == ('match', []), 'method')
        return
    require(t.fdes[addr]['end'] == addr+60 and V['frame'](t.frame(addr)) == record['unwind'] and
            record['fields'] == [[3, 22, -4], [43, 22, -4], [51, 4, -4]] and
            '11RandomState3new4KEYS' in record['tls'], 'accessor')
    node, code = t.body(addr, 60), bytes.fromhex(record['code'])
    for off in (3, 43):
        tls(code, node, off)
    require(code[7:40] == node[7:40] and code[47:51] == node[47:51] and code[55:] == node[55:]
            and code[50:55] == b'\xe8'+bytes(4), 'accessor body')
    require(addr+55+int.from_bytes(node[51:55], 'little', signed=True) in t.fdes, 'initializer call')


def compare(nd, t, a, record):
    fields, code = record['fields'], bytes.fromhex(record['code'])
    require(t.fdes[a]['end'] == a+len(code) and V['frame'](t.frame(a)) == record['unwind'], 'unwind')
    body, placed = R['place'](nd, a, code, fields, {})
    agent_json = a in (0x1ed1180, 0x40b9cd0)
    entries, delayed = F['compare_tables'](code, fields, placed, hoist='rbx' if agent_json or a == 0x1f38bd0 else 'r13')
    if a == 0x1f38bd0:
        require(delayed == 1 and code[0x162:0x16b] == bytes.fromhex('486304834801d8ffe0'), 'key dispatch')
    if agent_json:
        require(delayed == 1 and code[0x1e4:0x1ed] == bytes.fromhex('48630c8b4801d9ffe1'), 'agent dispatch')
    total = Counter(size=len(code), fixed=len(code)-4*len(fields), table_entries=entries,
                    raw=sum(i == j for i, j in zip(body, code, strict=True)), hoisted=delayed,
                    sites=len(record['unwind']['sites'] or []))
    data, last = {}, 0
    for (off, kind, add, d), row in zip(fields, placed, strict=True):
        require(last <= off <= len(code)-4 and code[off:off+4] == bytes(4), 'field')
        last = off+4
        if kind == 22:
            require(add == -4 and d[0] == 'call' and '11RandomState3new4KEYS' in d[1], 'random keys')
            tls(code, body, off)
            total['fixed'] -= 3
            total['tls'] += 1
            continue
        require(kind in (2, 4, 9), 'relocation')
        addr = row['destination']
        if add != -4 and d[0] != 'table':
            require((kind, add, d) == (2, 12, ['bytes', '00'*16]) and
                    not any(nd.i.relative(addr+j) for j in (0, 8)), 'interior data')
        total[d[0]] += 1
        if d[0] == 'call':
            require(row['content'].startswith('filled:'), 'call destination')
            continue
        require(row['content'] == R['N'].EQUAL and d[0] in ('obj', 'bytes', 'table'), 'data')
        data[off] = addr
        if d[0] == 'obj':
            for delta, sub in d[2]:
                target = nd.i.relative(addr+delta)
                require(target and sub[0] in ('fn', 'bytes'), 'object pointer')
                if sub[0] == 'fn':
                    check_method(t, target, sub[5])
                    total['methods'] += 1
                else:
                    total['slices'] += 1
    return total, data


def check(doc, nd, t):
    builds = {hex(a): build for build, group in SCOPE.items() for a in group}
    inputs, history = F['candidates'](), F['history']()
    functions, matches = doc['functions'], doc['matches']
    require(doc['target_sha256'] == uc.SHA256 and matches.keys() == builds.keys(), 'scope')
    require({m['key'] for m in matches.values()} == functions.keys() and
            all(sha(encoded(r)) == key for key, r in functions.items()), 'body records')
    rows = ['start\tbuild\tbytes\tfixed\traw\ttls\tdata\tunrecorded\tmethods\tobject']
    total, old = Counter(), Counter()
    for va, m in sorted(matches.items()):
        addr = int(va, 16)
        src = inputs[addr]
        require({build for build, _ in m['sources']} == {builds[va]}, 'reader build')
        stats, data = compare(nd, t, addr, functions[m['key']])
        require(stats['size'] == int(src['bytes']), 'extent')
        if src['audited'] == 'yes':
            require(data.keys() == history[va].keys(), f'audit offsets {va}')
            old.update(history[va].values())
        else:
            require(len(data) == int(src['not_recorded']), 'inventory')
            old['outside audit'] += len(data)
        total.update(stats)
        rows.append('\t'.join(map(str, [va, builds[va], stats['size'], stats['fixed'], stats['raw'],
                                        stats['tls'], len(data), src['not_recorded'], stats['methods'], m['key']])))
    print('node #115', uc.SHA256)
    print(len(matches), 'FDEs', len(functions), 'objects', sha(encoded(doc)))
    print(dict(sorted(total.items())))
    print(dict(sorted(old.items())))
    return '\n'.join(rows)+'\n'


def callee(o, sec, start, n):
    if n not in (3026, 3055):
        return C['helper'](o, sec, start, n)
    code, _ = o.body(sec, start, n)
    rel = [[off-start, k, add] for off, (k, _, add) in sorted(o.relocations(sec).items())
           if start <= off < start+n]
    return dict(code=code.hex(), fields=rel, unwind=V['frame'](o.frame(sec, start)), sequence=True)


def sequence(t, dest, h, doc):
    # Each TLS-bearing callee is itself one of the checked AgentTracker readers.
    require(dest in (0x180fd00, 0x2f94e10, 0x47e7620), 'sequence address')
    src = doc['functions'][doc['matches'][hex(dest)]['key']]
    require(h['fields'] == [r[:3] for r in src['fields']] and h['code'] == src['code'] and
            h['unwind'] == src['unwind'] == V['frame'](t.frame(dest)), 'sequence body')


def controls(doc, nd, t):
    reader = doc['functions'][doc['matches']['0x40b9cd0']['key']]
    code = bytes.fromhex(reader['code'])
    node = bytearray(t.body(0x40b9cd0, len(code)))
    for i in (4338, 4340):
        changed = node.copy()
        changed[i] ^= 1
        try:
            tls(code, changed, 4340)
        except ValueError as exc:
            require(str(exc) == 'TLS rewrite', 'wrong control')
        else:
            raise ValueError('accepted wrong TLS load')
    bad = deepcopy(reader)
    field = next(d for _, _, _, d in bad['fields'] if d[0] == 'bytes' and
                 bytes.fromhex(d[1]) == b'user_to_main_agent')
    field[1] = b'user_to_main_agEnt'.hex()
    try:
        compare(nd, t, 0x40b9cd0, bad)
    except SystemExit as exc:
        require('differs (bytes)' in str(exc), str(exc))
    else:
        raise ValueError('changed agent field')
    print('TLS instruction, thread offset and agent field mutations rejected')


def run(folders):
    edges = runpy.run_path(str(HERE/'edges.py'))
    nd, t = R['N'].Node(R['E'].Image()), uc.load_target()
    raw = lzma.decompress(ARCHIVE.read_bytes())
    doc = json.loads(raw)
    require(check(doc, nd, t) == (HERE/'trackers.tsv').read_text(), 'readers')
    controls(doc, nd, t)
    tables = []
    for i, name in enumerate(('tracker-helpers', 'tracker-io')):
        blob = lzma.decompress((HERE/(name+'.json.xz')).read_bytes())
        if i < len(folders):
            fresh = edges['extract'](Path(folders[i]), doc, nd, t, tracker=globals())
            require(encoded(fresh) == blob, 'helper extraction')
        tab = edges['check'](nd, t, doc, json.loads(blob), tracker=globals())
        tables.append([line.split('\t') for line in tab.splitlines()[1:]])
        if not i:
            require(tab == (HERE/'tracker-edges.tsv').read_text(), 'baseline calls')
    delta = ['start\toffset\tdestination\tbaseline\twith_io_user\tcandidates(size:status:diffs)']
    pairs = Counter()
    for first, other in zip(*tables, strict=True):
        require(first[:5] == other[:5], 'call placement')
        pairs[first[5], other[5]] += 1
        if first != other:
            delta.append('\t'.join(first[:2]+first[4:6]+other[5:]))
    print('baseline to pointer build', sorted(pairs.items()))
    return '\n'.join(delta)+'\n'


if __name__ == '__main__':
    require(run(sys.argv[1:]) == (HERE/'tracker-io.tsv').read_text(), 'second build')
