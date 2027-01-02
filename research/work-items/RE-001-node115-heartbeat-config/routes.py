"""RE-001 #3929. Rebuild eight review sets and the shared file-reader subgraph. MIT."""
from collections import Counter
import csv
import gzip
import json
import sys

from check import HERE, BASE, A, B, C, D, CACHE, VECTOR, LOCK, S, M, JSON, SHA, TARGET, Image, read, sha, dest, load_fdes
from buckets import inv
from reconcile import sources
from branches import audit

SNAPSHOT = '9f757598e451611aa7126ef988a698cb2985461c'
DECODERS = {
    0x50dad90: (0x5258670, 0x4788360),
    0x50db0f0: (0x5258920, 0x4a49820),
    CACHE: (0x5258780, 0x48c7510),
    0x50db930: (0x5257cb0, 0x49eea80),
    0x50dbcb0: (0x5257e30, 0x48d0280),
    0x50dc030: (0x5258bc0, 0x4951b60),
    0x50dc3d0: (0x52581f0, 0x47aa570),
    VECTOR: (0x5258520, 0x4b64f60),
    LOCK: (JSON, 0x4a37250),
    0x50dce20: (0x52580d0, 0x4aeedc0),
    0x50dd140: (0x5257fc0, 0x4bd33e0),
}


def emit(name, data):
    path = HERE / name
    if sys.argv[1:] == ['--write']:
        path.write_bytes(gzip.compress(data, mtime=0) if name.endswith('.gzip') else data)
    else:
        actual = path.read_bytes()
        if not (data == (gzip.decompress(actual) if name.endswith('.gzip') else actual)):
            raise AssertionError(name)
    return sha(data)


def table(name, rows):
    return emit(name, ''.join('\t'.join(map(str, row))+'\n' for row in rows).encode())


def run():
    inv.BASE = SNAPSHOT
    image = Image(TARGET.read_bytes())
    if not (sha(image.data) == SHA):
        raise AssertionError()
    ends = dict(load_fdes(image.data))
    registry, outside = inv.registry(image, ends)
    digests, groups = sources(registry)
    mapped, entries, literals = inv.mapping(image, ends)
    edges, inc, loc, paths, strings, slots, used, missing, indirect, shape, strict = inv.graph(image, ends, literals)
    for row in json.loads((BASE.parent/'RE-001-node115-error-object-tables/scopes.json').read_bytes())['upcasts']:
        a, pc, base, slot, d = [int(x, 16) for x in row]
        if not (image.relative[slot] == d and image.relative[base+40] in (slot, slot-24)):
            raise AssertionError()
        edges[a].add((pc, 'upcast', d, slot))
        inc[d].add(a)
        used.add(slot)
    previous = gzip.decompress((BASE/'members.tsv.gzip').read_bytes())
    if not (sha(previous) == json.loads((BASE/'counts.json').read_bytes())['members']['sha256']):
        raise AssertionError()
    old = {int(r['start'], 16): r for r in csv.DictReader(previous.decode().splitlines(), delimiter='\t')}
    members = {}
    for a, r in old.items():
        if not (ends[a] == int(r['end'], 16) and shape[a] == int(r['shape'], 16)):
            raise AssertionError()
        if not (strict[a] == int(r['with_targets'], 16)):
            raise AssertionError()
        if a not in registry:
            if not (r['basis'] != 'registry'):
                raise AssertionError()
            members[a] = (r['component'], r['basis'], r['comparison'], r['window'])
    for a, w in registry.items():
        c = w['component']
        if w.get('dependency') or c not in inv.LANE:
            continue
        if c in ('constants', 'serialization') and a not in old:
            if not (a == 0x268fe60 and c == 'constants' and c not in entries[a]):
                raise AssertionError()
            continue
        members[a] = (c, 'registry', inv.status(w), w['id'])
    result = json.loads((HERE/'records.json').read_bytes())
    if not (result['sha256'] == SHA):
        raise AssertionError()
    if not (dict(result['inventory']['readers']) == {a: ends[a] for a in DECODERS}):
        raise AssertionError()
    for row in json.loads((HERE/'census.json').read_bytes())['records']:
        a = row['start']
        if not (a not in registry and a in (CACHE, VECTOR) and row['end'] == ends[a]):
            raise AssertionError()
        if not (row['target_body_sha256'] == sha(read(image, a, ends[a]-a))):
            raise AssertionError()
        digests[a] = row['source_body_sha256']
        groups[digests[a]].add(a)
        members[a] = ('foundation', 'reader', 'reloc', 'node115-foundation-config-read-'+format(a, 'x'))
    if not (S not in registry and S not in members):
        raise AssertionError()
    members[S] = ('node-runtime', 'heartbeat-output', 'extent', 'records.json')
    # Use one owner for the generic file reader and its adapters. Retain the
    # previous allocations for review and the actual registry IDs for replay.
    adapters = {A, B, C, D}
    for a in adapters | DECODERS.keys():
        c, basis, comparison, window = members[a]
        if not (comparison in ('raw', 'reloc') and c in ('foundation', 'transport', 'node-runtime')):
            raise AssertionError()
        if c != 'foundation':
            members[a] = ('foundation', 'reader-from-'+c, comparison, window)
    changes = []
    for a in sorted(members.keys() | old.keys()):
        before = old.get(a, {})
        after = members.get(a, ('outside', '-', '-', '-'))
        if (before.get('component'), before.get('comparison')) != (after[0], after[2]):
            changes.append([hex(a), before.get('component'), before.get('comparison'), after[0], after[2],
                            registry.get(a, {}).get('id')])
    report = dict(target=SHA, snapshot=SNAPSHOT, outside_full_fde=outside, changes=changes, components={})
    def call(src, pc, d):
        raw = read(image, pc, 5)
        if not (src <= pc and pc+5 <= ends[src] and raw[0] == 0xe8 and dest(raw, pc, 1) == d):
            raise AssertionError()
        if not ((pc, 'call', d, 0) in edges[src]):
            raise AssertionError()
        return [hex(src), hex(ends[src]), hex(pc), raw.hex(), hex(d), hex(ends[d])]
    routes = []
    for a, (j, m) in DECODERS.items():
        if not (not slots[a] and inc[a]):
            raise AssertionError()
        incoming = [call(x, pc, a) for x in sorted(inc[a]) for pc, k, d, slot in sorted(edges[x]) if d == a]
        outgoing = {d: call(a, pc, d) for pc, k, d, slot in sorted(edges[a]) if k == 'call' and d in adapters | {j, m}}
        if not (outgoing.keys() == adapters | {j, m}):
            raise AssertionError()
        # The parse branches are identified by the error adapter that follows.
        order = [d for d in outgoing if d not in (A, B)]
        if not (order == [j, D, m, C]):
            raise AssertionError()
        routes.append(dict(reader=hex(a), incoming=incoming, json=outgoing[j], rmp=outgoing[m],
                           errors=[outgoing[d] for d in sorted(adapters)]))
    if not (all(inc[a] == set(DECODERS) for a in adapters)):
        raise AssertionError()
    if not (len({d for ds in DECODERS.values() for d in ds}) == 22):
        raise AssertionError()
    if not (sum(len(r['incoming']) for r in routes) == 15):
        raise AssertionError()
    report['routes'] = routes
    if not (read(image, 0x64b8118+16, 8) == bytes.fromhex('c300000020000000')):
        raise AssertionError()
    if not (read(image, image.relative[0x64b8118], 14) == b'base/src/fu.rs'):
        raise AssertionError()
    if not (any(pc == 0x5a96309 and p == 0x64b8118 for pc, p, _ in loc[0x5a96140])):
        raise AssertionError()
    if not ({0x4ec71b0, 0x595aff0} == inc[CACHE] and inc[VECTOR] == {0x5a96140}):
        raise AssertionError()
    if not (all(ends[a] <= b for a, b in zip(sorted(members), sorted(members)[1:]))):
        raise AssertionError()
    relaxed, report['partitions'], pairs = audit(image, ends, shape, strict, groups, members)
    report['pairs_sha256'] = table('pairs.tsv.gzip', pairs)
    rows = [['start','end','component','basis','comparison','window','shape','with_targets','source_group','group_size',
             'distinct_bindings','branch_only','caller/site/kind/slot','location','string','indirect','unresolved','unused_slots']]
    external = [['caller','site','kind','destination','slot','owner','comparison']]
    supplemental = {0x59f6ce0:'serde_core', 0x5ab1af0:'serde_json', 0x159bf00:'serde_core', JSON:'serde_json', M:'rmp-serde'}
    if not (not supplemental.keys() & (registry.keys() | members.keys())):
        raise AssertionError()
    unresolved = set()
    print('node 115', SHA, SNAPSHOT)
    for c in inv.LANE:
        group = sorted(a for a, r in members.items() if r[0] == c)
        frontier = set()
        for a in group:
            siblings = groups[digests[a]] if a in digests else set()
            refs = len({strict[b] for b in siblings})
            src = min(inc[a], default=None)
            witness = '-'
            if src is not None:
                pc, k, _, slot = min(e for e in edges[src] if e[2] == a)
                witness = f'{src:x}/{pc:x}/{k}/{slot:x}'
            rows.append([hex(a), hex(ends[a]), *members[a], hex(shape[a]), hex(strict[a]),
                         hex(min(siblings)) if siblings else '-', len(siblings), refs, int(a in relaxed[c]), witness,
                         ','.join(f'{pc:x}/{p:x}' for pc,p,_ in sorted(loc[a])) or '-',
                         ','.join(f'{pc:x}/{p:x}' for pc,p in sorted(strings[a])) or '-',
                         indirect[a], missing[a], len(slots[a]-used)])
            for pc, k, d, slot in sorted(edges[a]):
                w = registry.get(d, {})
                if d in members:
                    owner, _, state, _ = members[d]
                    if owner == c:
                        continue
                elif d in supplemental:
                    owner, state = supplemental[d], 'extent' if d == M else 'supplemental-reloc'
                else:
                    owner, state = w.get('dependency') or w.get('component', 'unknown'), inv.status(w)
                if owner == 'unknown':
                    frontier.add(d)
                external.append([hex(a),hex(pc),k,hex(d),hex(slot),owner,state])
        unresolved.update(frontier)
        states = Counter(members[a][2] for a in group)
        report['components'][c] = dict(intervals=len(group), bytes=sum(ends[a]-a for a in group), comparisons=states,
            unallocated=len(frontier), indirect=sum(indirect[a] for a in group), unresolved=sum(missing[a] for a in group),
            unused_slots=sum(len(slots[a]-used) for a in group), branch_only=len(relaxed[c]))
        print(c, len(group), sorted(states.items()), 'unknown', len(frontier))
    report['members_sha256'] = table('members.tsv.gzip', rows)
    report['external_sha256'] = table('external.tsv.gzip', external)
    print('union', len(members), sorted(Counter(r[2] for r in members.values()).items()), len(external)-1, len(unresolved))
    print('readers', sum(ends[a]-a for a in DECODERS), 'adapters', sum(ends[a]-a for a in adapters))
    emit('routes.json', (json.dumps(report, sort_keys=True, indent=2)+'\n').encode())


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    run()
