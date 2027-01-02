"""Recompute the seven proposals' reachable open frontier with the JSON cuts."""
from collections import Counter, defaultdict
import csv
import json
import subprocess
import sys

from replay import HERE, OLD, BANDS, base, sha
import closure

REV = 'bdff2bb1966fdfc520f3a32ed22fa8d27dd4b1ef'


def main():
    graph = closure.Graph(closure.rpc.TARGET.read_bytes(), '--cache' in sys.argv)
    raw = subprocess.check_output(['git','show',REV+':research/catalogue/byte-coverage.json'])
    doc = json.loads(raw)
    if not (doc['targets']['node115']['sha256'] == closure.SHA):
        raise AssertionError()
    owners, status, ids = {}, {}, {}
    proposed = {}
    with (OLD.parent/'RE-001-node115-staking-epoch-default/inventory.tsv').open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            a = int(r['start'],16)
            if not (a not in proposed and graph.end[a] == int(r['end'],16)):
                raise AssertionError()
            proposed[a] = r['component']
    if not (len(proposed) == 3564):
        raise AssertionError()
    changes = {}
    for w in doc['windows']+doc['extent_mismatches']:
        if w['target'] != 'node115':
            continue
        a = w['start']
        c = 'dep/'+w['dependency'] if w.get('dependency') else w['component']
        if graph.end.get(a) != w['end']:
            if not (c not in closure.LANE and a not in proposed):
                raise AssertionError()
            continue
        if not (a not in owners):
            raise AssertionError()
        owners[a], ids[a] = c, w['id']
        status[a] = 'raw' if w.get('raw_equal') else 'reloc' if w.get('relocation_qualified') else 'miss'
    for name in ('deployer-pair','agent-map-default','staking-epoch-default','staking-validator-set-json'):
        folder = HERE if name.endswith('json') else OLD.parent/('RE-001-node115-'+name)
        base.HERE = folder
        prefix = json.loads((folder/'plan.json').read_text())['prefix']
        for w in base.verify()['windows']:
            a = w['start']
            if not (a not in owners and graph.end[a] == w['end']):
                raise AssertionError()
            owners[a] = 'dep/'+w['dependency'] if w.get('dependency') else w['component']
            status[a],ids[a] = 'reloc',prefix+format(a,'x')
    for a,c in owners.items():
        if c in closure.LANE:
            if not (status[a] in ('raw','reloc')):
                raise AssertionError()
            if not (proposed.setdefault(a,c) == c):
                raise AssertionError()
        elif a in proposed:
            changes[hex(a)] = [proposed.pop(a),c,ids[a]]
    if not (set(changes)=={'0x268d460','0x38a1870'}):
        raise AssertionError()
    cuts = {a for _,_,_,a,_,_ in BANDS}
    if not (not cuts.intersection(proposed)):
        raise AssertionError()
    for _,parent,pcs,a,epoch,_ in BANDS:
        if not (graph.referrers(a)=={parent}):
            raise AssertionError()
        if not ({pc for dest,k,pc in graph.sites[parent] if dest==a and k=='call'}==set(pcs)):
            raise AssertionError()
        if not (proposed[parent] == proposed[epoch] == 'staking'):
            raise AssertionError()
        if not (owners[a]=='dep/vendored-crates'):
            raise AssertionError()
    by_hash = defaultdict(list)
    text = graph.sec['.text']
    off = text['offset']-text['address']
    for a in graph.starts:
        by_hash[sha(graph.data[a+off:graph.end[a]+off])].append(a)
    twins = {a:hex(v[0]) for v in by_hash.values() if len(v)>1 for a in v}
    summary = dict(target=closure.SHA,revision=REV,coverage_sha256=sha(raw),
                   removed=changes,components={})
    # Keep alternate comparisons separate from registration and count each VA once.
    probes = defaultdict(set)
    for name in ('agent-map-default','epoch-state-time','deployer-pair'):
        folder = OLD.parent/('RE-001-node115-'+name)
        comparisons = json.loads((folder/'census.json').read_text())['comparisons']
        if name=='deployer-pair':
            for chain in comparisons:
                r = chain['reader']
                if not (r['result']=='qualified'):
                    raise AssertionError()
                probes[int(r['start'],16)].add('reloc')
        else:
            for key,r in comparisons.items():
                if not (r['relocation_qualified']):
                    raise AssertionError()
                probes[int(key,16)].add('reloc')
    for d in json.loads((HERE/'census.json').read_text())['details']:
        for k in ('parent','epoch'):
            r = d['extent_mismatches'][k]
            a = int(r['start'],16)
            if not (graph.end[a] == int(r['end'],16) != a + r['source_length']):
                raise AssertionError()
            probes[a].add('extent')
    rows, reached, paths_by_va = [], defaultdict(set), defaultdict(list)
    for c in closure.LANE:
        members = {a for a in proposed if proposed[a]==c}
        def frontier(known):
            paths = closure.walk(graph,members,known)
            unassigned = {a for kind,a in paths if kind=='f' and a not in known and a not in proposed}
            return unassigned, paths
        before, _ = frontier(owners.keys()-cuts)
        after, paths = frontier(owners)
        if not (after <= before):
            raise AssertionError()
        for a in after:
            reached[a].add(c)
            node = ('f',a)
            chain = []
            while paths[node] is not None:
                parent = paths[node]
                if not (node in graph.edges[parent]):
                    raise AssertionError()
                chain.append(f'{parent[0]}{parent[1]:x}')
                node = parent
            if not (node[0]=='f' and node[1] in members):
                raise AssertionError()
            paths_by_va[a].append(c+'='+'>'.join(reversed(chain)))
        counts = Counter(status.get(a,'open') for a in members)
        summary['components'][c] = dict(members=len(members),split=counts,
            open_probes=dict(Counter(closure.join(probes.get(a,())) for a in members if a not in owners)),
            bytes=sum(graph.end[a]-a for a in members),frontier=len(after),
            removed_from_frontier=sorted(map(hex,before-after)),
            exact_copy_members=len(members & twins.keys()),
            indirect_sites=sum(len(graph.indirect[a]) for a in members))
        print(c,len(members),counts,len(after),sorted(map(hex,before-after)))
    for a in sorted(set(proposed)|set(reached)|cuts):
        refs = graph.referrers(a)
        rows.append([hex(a),hex(graph.end[a]),proposed.get(a,'-'),status.get(a,'open'),
                     ids.get(a,'-'),twins.get(a,'-'),closure.join(reached.get(a,())),len(refs),
                     closure.join(hex(f) for f in sorted(refs)[:3]),
                     closure.join(probes.get(a,())),closure.join(paths_by_va.get(a,()))])
    summary.update(members=len(proposed),frontier=len(reached),
                   multiple_frontiers=sum(len(v)>1 for v in reached.values()))
    if not (len(rows) == len(proposed)+len(reached)+len(cuts)):
        raise AssertionError()
    if not (all(len(paths_by_va[a])==len(v) for a,v in reached.items())):
        raise AssertionError()
    print(len(proposed),len(reached),summary['multiple_frontiers'])
    write = '--write' in sys.argv
    closure.HERE = HERE
    closure.emit('inventory.tsv','start end proposal status window raw_group frontier referrers sample probe paths',rows,write)
    closure.save('frontier.json',json.dumps(summary,sort_keys=True,indent=1)+'\n',write)


if __name__ == '__main__':
    main()
