"""RE-001 #3914. Bind the clone calls shared by quorum search and lookup on #115."""
from collections import Counter
import csv
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
V = runpy.run_path(str(HERE.parent/'RE-001-i3914-reader-fields-115/values.py'))
F, T, R, C, uc, require, encoded, sha = (V[k] for k in ('F', 'T', 'R', 'C', 'uc', 'require', 'encoded', 'sha'))
GROUPS = {
    'search': (0x28aa370, 0x28ab0a0, 0x5373e40, 0x5374b70),
    'lookup3': (0x28ae260, 0x28ae690, 0x53779c0, 0x5377df0),
    'prune': (0x28ac490, 0x28aced0, 0x5376540, 0x5376f80),
}
# Relative to each parent, at the displacement. First map tree/deque, then second.
CLONES = {'search': (2674, 2689, 2874, 2886), 'lookup3': (706, 604, 816, 835)}
EXTERNAL = {'_Unwind_Resume': 0x63f0a50, '_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30}
ARCHIVE = HERE/'paths.json.xz'


def capture(folder, nd, t, tag):
    defs = C['Definitions'](folder, tag)
    objects = {o.data: o for o, _, _ in defs.positions}
    calls, helpers = {}, {}

    def follow(build, key, raw, sym, fields):
        o = objects[raw.data]
        edges = []
        for off, kind, add, d in fields:
            if d[0] != 'call':
                continue
            k, idx, delta = o.relocations(sym[3])[sym[4]+off]
            require((k, delta) == (kind, add) and add == -4, 'call relocation')
            name = o.text(o.syms[idx][0])
            digest = None
            if name in EXTERNAL or name == 'memcmp':
                require(not o.syms[idx][2] and not defs.names[name], 'external')
            else:
                name, pos = defs.resolve(o, idx)
                name = T['short'](name)
                helper = C['helper'](*pos)
                digest = sha(encoded(helper))
                helpers[digest] = helper
            require(d[1] in (name, '?'), 'symbol')
            edges.append((off, name, digest))
        require(calls.setdefault(key, edges) == edges, 'ambiguous edges')

    parent = F['extract'](folder, nd, t, follow, selection={tag: GROUPS[tag]}, normalize=T['normalize'])
    return dict(parent=parent, calls=calls, helpers=helpers)


def rebuild(folder, nd, t):
    results = {tag: capture(folder, nd, t, tag) for tag in GROUPS}
    # Independent build of the IntoIter destructor. No parent credit from this run.
    p = results['prune']
    calls, = p['calls'].values()
    name, = [name for off, name, _ in calls if off == 2314]
    defs = C['Definitions'](folder, 'prune7')
    pos, = defs.readers[name, 336]
    results['prune7'] = dict(name=name, helper=C['helper'](*pos, 336))
    return results


def endpoint(t, nd, a, op, field, name):
    off, kind, _, _ = field
    addr = op['destination']
    if name == 'memcmp':
        raw = t.body(a+off-3, 3)
        require(kind == 9 and nd.i.got[addr] == 'import:memcmp' and
                (raw[-2:] == b'\xff\x15' or off == 310 and raw == b'\x48\x8b\x1d'), 'memcmp')
        return addr
    return C['destination'](t, nd.i, a, op, field)[1]


def status(t, dest, name, record, alternative):
    if record is None:
        if name == 'memcmp':
            return 'import'
        require(EXTERNAL[name] == dest, 'external address')
        return 'external'
    if alternative:
        alt = alternative['helper']
        require(name == alternative['name'] and 'IntoIter' in name and 'Drop' in name, 'drop type')
        frame = alt['unwind']
        require(record == dict(alt, unwind=dict(frame, cfa=frame['cfa']+'00000000')), 'CFA control')
        require(C['compare'](t, dest, alt) == ('match', []), 'independent destructor')
        return 'extra-padding/match7'
    result, delta = C['compare'](t, dest, record)
    require(not delta and result in ('extent', 'match'), 'callee')
    return result


def direct(t, caller, offset):
    require(caller+offset+5 <= t.fdes[caller]['end'], 'caller extent')
    op, disp = struct.unpack('<Bi', t.body(caller+offset, 5))
    require(op == 232, 'direct caller')
    return caller+offset+5+disp


def crosscheck(t, targets, refs):
    for i, lookup in enumerate(GROUPS['lookup3']):
        search = GROUPS['search'][i]
        live, read = ([targets[a, off] for off in CLONES[tag]] for a, tag in
                      ((search, 'search'), (lookup, 'lookup3')))
        require([x[0] for x in live] == [x[0] for x in read] and len({x[0] for x in live}) == 4,
                'map clone destinations')
        require([x[1] for x in read] == ['match']*4 and
                [x[1] for x in live] == ['match', 'extent']*2, 'clone comparisons')
        require([refs[search][k] for k in (3213, 3228)] == [refs[lookup][k] for k in (1005, 1018)],
                'deque locations')
        require([refs[search][k] for k in (2377, 2389)] ==
                [refs[GROUPS['prune'][i]][k] for k in (2013, 2021)], 'conversion constants')
    # This does not assign a concrete key type to indistinguishable lookups.
    for caller, writer, index in ((0x5afa3b0, 0x5afadd0, 0), (0x5afa5d0, 0x5afa7f0, 1)):
        require(direct(t, caller, 0x24) == GROUPS['search'][2+index] and
                direct(t, caller, 0x15f) == direct(t, writer, 0x4de) == GROUPS['prune'][3-index],
                'recheck and insert')


def check(doc, nd, t):
    with (HERE.parent/'RE-001-node115-l1-shared-binary-inventory/operands.tsv').open() as src:
        old = {int(r['start'], 16): int(r['not_recorded']) for r in csv.DictReader(src, delimiter='\t')}
    totals, verdicts = Counter(), Counter()
    targets, refs = {}, {}
    rows = ['start\tbuild\tbytes\tfixed\tsites\tnot_recorded\tdata(offset=address)']
    calls = ['start\toffset\tfield_target\tdestination\tcompiled\tnode\tresult\tsymbol']
    for tag, group in GROUPS.items():
        g = doc[tag]
        helpers = g['helpers']
        require(all(sha(encoded(h)) == k for k, h in helpers.items()), 'helper digest')
        for a, key, f, stats, data in V['check_group'](g['parent'], nd, t, tag, group):
            refs[a] = data
            totals.update(stats)
            require(len(refs[a]) == old[a], 'inventory data count')
            fields = ','.join(f'{off}={addr:#x}' for off, addr in refs[a].items())
            rows.append('\t'.join(map(str, (hex(a), tag, stats['size'], stats['fixed'], stats['sites'], old[a], fields))))
            _, placed = R['place'](nd, a, bytes.fromhex(f['code']), f['fields'], {})
            pairs = [(b, r) for b, r in zip(f['fields'], placed, strict=True) if b[3][0] == 'call']
            for (field, op), (off, name, digest) in zip(pairs, g['calls'][key], strict=True):
                require(off == field[0] and field[3][1] in (name, '?'), 'edge')
                dest = endpoint(t, nd, a, op, field, name)
                rec = helpers[digest] if digest else None
                other = doc['prune7'] if tag == 'prune' and off == 2314 else None
                result = status(t, dest, name, rec, other)
                targets[a, off] = (dest, result)
                verdicts[result] += 1
                n = len(rec['code'])//2 if rec else '-'
                size = t.fdes[dest]['end']-dest if dest in t.fdes else '-'
                calls.append('\t'.join(map(str, (hex(a), off, hex(op['destination']), hex(dest), n, size, result, name))))
    crosscheck(t, targets, refs)
    print('node #115', uc.SHA256)
    print('12 FDEs', sha(encoded(doc)))
    print(dict(sorted(totals.items())))
    print(dict(sorted(verdicts.items())))
    return {'paths.tsv': rows, 'paths-calls.tsv': calls}


if __name__ == '__main__':
    node = R['N'].Node(R['E'].Image())
    target = uc.load_target()
    write = len(sys.argv) == 3 and sys.argv[1] == '--write'
    if len(sys.argv) > 1:
        payload = lzma.compress(encoded(rebuild(Path(sys.argv[-1]), node, target)))
        if write:
            ARCHIVE.write_bytes(payload)
        require(ARCHIVE.read_bytes() == payload, 'rebuild')
    for filename, records in check(json.loads(lzma.decompress(ARCHIVE.read_bytes())), node, target).items():
        path = HERE/filename
        raw = ('\n'.join(records)+'\n').encode()
        if write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, filename)
