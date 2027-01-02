"""Reconcile the seven inventories with the CStaking visitor and dependency results."""
import csv
import json
import subprocess
import sys
from collections import Counter, defaultdict
from trace import HERE, ITEMS, base, closure, sha

REV = 'c4e583b4958078130c87c93d1276bd818a93b3c7'
OLD = ITEMS/'RE-001-node115-evm-broadcaster'
LANE = closure.LANE


def run():
    if not __debug__:
        raise RuntimeError('requires assertions')
    t = base.Target()
    g = closure.Graph(t.raw,'--cache' in sys.argv)
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    data = json.loads(raw)
    if not (data['targets']['node115']['sha256'] == base.SHA):
        raise AssertionError()
    prior = (OLD/'inventory.tsv').read_bytes()
    with (OLD/'inventory.tsv').open() as stream:
        rows = {int(r['start'],16):r for r in csv.DictReader(stream,delimiter='\t')}
    proposal = {a:r['proposal'] for a,r in rows.items() if r['proposal'] != '-'}
    if not (len(proposal) == 3607):
        raise AssertionError()
    known,status,names = {},{},{}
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
        known[a],names[a] = owner,w['id']
        status[a] = 'raw' if w.get('raw_equal') else 'reloc' if w.get('relocation_qualified') else 'miss'
    for packet in (ITEMS/'RE-001-node115-staking-nodeip-enum', OLD, HERE):
        base.HERE = packet
        prefix = json.loads((packet/'plan.json').read_text())['prefix']
        doc = base.verify()
        if not (doc['target_sha256'] == base.SHA):
            raise AssertionError()
        for w in doc['windows']:
            a = w['start']
            if not (a not in known and g.end[a] == w['end']):
                raise AssertionError()
            known[a] = 'dep/'+w['dependency'] if w['dependency'] else w['component']
            names[a],status[a] = prefix+format(a,'x'),'reloc'
    changes = {}
    for a,c in known.items():
        if c in LANE:
            if a not in proposal:
                changes[hex(a)] = ['-',c,names[a]]
            if not (proposal.setdefault(a,c) == c):
                raise AssertionError()
        elif a in proposal:
            changes[hex(a)] = [proposal.pop(a),c,names[a]]
    records = json.loads((HERE/'records.json').read_text())
    if not (records['target_sha256'] == base.SHA):
        raise AssertionError()
    for key,r in records['visitors'].items():
        a = int(key,16)
        parent = int(r['edges'][0][0],16)
        classifier = int(r['edges'][1][-1],16)
        if not (a not in proposal and a not in known):
            raise AssertionError()
        if not (known[parent] == known[classifier] == 'staking'):
            raise AssertionError()
        if not (g.referrers(a) == {parent} and g.end[a] == int(r['outer']['end'],16)):
            raise AssertionError()
        if not (sha(t.read(a,g.end[a]-a)) == r['outer']['target_sha256']):
            raise AssertionError()
        proposal[a],status[a],names[a] = 'staking','miss','records.json#'+key
        changes[key] = ['-','staking',names[a]]
    if not (all(a not in proposal for a in [0x1f0c9c0,0x1f4a3a0,0x598de10,0x598f6c0])):
        raise AssertionError()
    if not (all(proposal[a] == 'staking' and status[a] == 'miss' for a in [0x182ac30,0x2fb0a00])):
        raise AssertionError()
    groups = defaultdict(list)
    for a in g.starts:
        groups[sha(t.read(a,g.end[a]-a))].append(a)
    twins = {a:hex(v[0]) for v in groups.values() if len(v)>1 for a in v}
    loc,_,anchors = closure.anchors(g)
    out = []
    stats = dict(target_sha256=base.SHA, catalogue_commit=REV, catalogue_sha256=sha(raw),
                 prior_sha256=sha(prior), changes=changes, components={})
    stops = {a for a,c in known.items() if not c.startswith('dep/')}
    for c in LANE:
        own = {a for a,owner in proposal.items() if owner==c}
        def outside(block):
            return {a for k,a in closure.walk(g,own,block) if k=='f' and a not in known and a not in proposal}
        near,far = outside(known),outside(stops)
        if not (near <= far):
            raise AssertionError()
        counts = Counter(status.get(a,'open') for a in own)
        stats['components'][c] = dict(proposed=len(own),split=counts,
            bytes=sum(g.end[a]-a for a in own),raw_copy_members=len(own & twins.keys()),
            indirect_sites=sum(len(g.indirect[a]) for a in own),
            open_outside=len(near),through_dependencies=len(far))
        print(c,len(own),counts,len(near),len(far))
        for a in sorted(own):
            refs = g.referrers(a)
            evidence = names.get(a,'prior#'+hex(a))
            if not (a in names or rows[a]['proposal']==c):
                raise AssertionError()
            out.append([hex(a),hex(g.end[a]),c,status.get(a,'open'),evidence,twins.get(a,'-'),
                        closure.join(loc[a]),closure.join(anchors[a]),len(refs),
                        closure.join(hex(x) for x in sorted(refs)[:3])])
    if not (len(out) == len(proposal)):
        raise AssertionError()
    stats.update(proposed=len(out),split=Counter(row[3] for row in out))
    closure.HERE = HERE
    write = '--write' in sys.argv
    closure.emit('members.tsv','start end proposal comparison evidence raw_group locations anchors referrers sample',out,write)
    closure.save('counts.json',json.dumps(stats,sort_keys=True,indent=1)+'\n',write)


if __name__ == '__main__':
    run()
