"""Revisit the seven proposals with the three action-wire visitors removed."""
import csv
from collections import Counter, defaultdict
import json
import subprocess
import sys

from compare import HERE, ITEMS, VISITORS, base, closure, sha

REV = 'af2f3f58c4ee186d19ea6955964a594a557280db'
OLD = ITEMS/'RE-001-node115-staking-validator-set-json'
LANE = closure.LANE


def run():
    if not __debug__:
        raise RuntimeError('replay requires assertions')
    t = base.Target()
    g = closure.Graph(t.raw, '--cache' in sys.argv)
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    data = json.loads(raw)
    if not (data['targets']['node115']['sha256'] == base.SHA):
        raise AssertionError()
    known, status, names, proposal = {}, {}, {}, {}
    with (OLD/'inventory.tsv').open() as stream:
        for r in csv.DictReader(stream, delimiter='\t'):
            if r['proposal'] != '-':
                a = int(r['start'],16)
                if not (g.end[a] == int(r['end'],16) and a not in proposal):
                    raise AssertionError()
                proposal[a] = r['proposal']
    if not (len(proposal) == 3600 and all(proposal[a]=='evm' for a in VISITORS)):
        raise AssertionError()
    for w in data['windows']+data['extent_mismatches']:
        if w['target'] != 'node115':
            continue
        a = w['start']
        owner = 'dep/'+w['dependency'] if w.get('dependency') else w['component']
        if g.end.get(a) != w['end']:
            if not (owner not in LANE and a not in proposal):
                raise AssertionError()
            continue
        if not (a not in known):
            raise AssertionError()
        known[a], names[a] = owner, w['id']
        status[a] = 'raw' if w.get('raw_equal') else 'reloc' if w.get('relocation_qualified') else 'miss'
    for packet in (ITEMS/'RE-001-node115-staking-json-peer-sets',
                   ITEMS/'RE-001-node115-staking-nodeip-enum', HERE):
        base.HERE = packet
        prefix = json.loads((packet/'plan.json').read_text())['prefix']
        packet_doc = base.verify()
        if not (packet_doc['target_sha256'] == base.SHA):
            raise AssertionError()
        for w in packet_doc['windows']:
            a = w['start']
            if not (a not in known and g.end[a] == w['end']):
                raise AssertionError()
            known[a] = 'dep/'+w['dependency'] if w['dependency'] else w['component']
            names[a], status[a] = prefix+format(a,'x'), 'reloc'
    removed = {}
    for a, owner in known.items():
        if owner in LANE:
            if not (proposal.setdefault(a,owner) == owner and status[a] in ('raw','reloc')):
                raise AssertionError()
        elif a in proposal:
            removed[hex(a)] = [proposal.pop(a), owner, names[a]]
    if not (all(known[a]=='action-wire' and a not in proposal for a in VISITORS)):
        raise AssertionError()
    group = defaultdict(list)
    for a in g.starts:
        group[sha(t.read(a,g.end[a]-a))].append(a)
    twins = {a:hex(v[0]) for v in group.values() if len(v)>1 for a in v}
    loc, _, proof = closure.anchors(g)
    summary = dict(target_sha256=base.SHA, catalogue_commit=REV, catalogue_sha256=sha(raw),
                   excluded=removed, components={})
    ordinary, extended = defaultdict(set), defaultdict(set)
    witness = {}
    stops = {a for a,c in known.items() if not c.startswith('dep/')}
    for c in LANE:
        own = {a for a,v in proposal.items() if v==c}
        paths = closure.walk(g, own, known)
        more = closure.walk(g, own, stops)
        if not (paths.keys() <= more.keys()):
            raise AssertionError()
        def outside(walk):
            return {a for k,a in walk if k=='f' and a not in known and a not in proposal}
        near, far = outside(paths), outside(more)
        for a in near:
            ordinary[a].add(c)
        for a in far:
            extended[a].add(c)
            if a in witness and (a not in near or witness[a][0] in ordinary[a]):
                continue
            walk = paths if a in near else more
            node = ('f',a)
            steps = []
            while walk[node]:
                prev = walk[node]
                if not (node in g.edges[prev]):
                    raise AssertionError()
                steps.append(prev)
                node = prev
            if not (node[0]=='f' and node[1] in own):
                raise AssertionError()
            if a not in near:
                if not (any(k=='f' and known.get(b,'').startswith('dep/') for k,b in steps)):
                    raise AssertionError()
            witness[a] = c, '>'.join(k+format(b,'x') for k,b in reversed(steps))
        counts = Counter(status.get(a,'open') for a in own)
        summary['components'][c] = dict(proposed=len(own), split=counts,
            bytes=sum(g.end[a]-a for a in own), raw_copy_members=len(own & twins.keys()),
            indirect_sites=sum(len(g.indirect[a]) for a in own),
            open_outside=len(near), through_dependencies=len(far), newly_visible=len(far-near))
        print(c,len(own),counts,len(near),len(far))
    rows = []
    for a in sorted(proposal.keys() | VISITORS | extended.keys()):
        refs = g.referrers(a)
        sample = witness.get(a, ('-','-'))
        if not (not ordinary.get(a) or sample[0] in ordinary[a]):
            raise AssertionError()
        rows.append([hex(a),hex(g.end[a]),proposal.get(a,'-'),status.get(a,'open'),
                     names.get(a,'-'),twins.get(a,'-'),closure.join(loc[a]),closure.join(proof[a]),
                     len(refs),closure.join(hex(x) for x in sorted(refs)[:3]),
                     closure.join(ordinary.get(a,())),closure.join(extended.get(a,())),
                     *sample])
    summary.update(proposed=len(proposal),split=Counter(status.get(a,'open') for a in proposal),
        open_outside=len(ordinary), through_dependencies=len(extended),
        shared_extended=sum(len(v)>1 for v in extended.values()))
    print(summary['proposed'],summary['split'],len(ordinary),len(extended))
    closure.HERE = HERE
    write = '--write' in sys.argv
    closure.emit('inventory.tsv','start end proposal comparison evidence raw_group locations anchors referrers sample near extended witness_owner predecessors',rows,write)
    closure.save('counts.json',json.dumps(summary,sort_keys=True,indent=1)+'\n',write)


if __name__ == '__main__':
    run()
