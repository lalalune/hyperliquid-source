"""Re-score the eight candidate inventories, retaining calls and distinct source reuse."""
from collections import Counter, defaultdict
import csv
import gzip
import json
import sys
from branches import audit
from buckets import A, P, U, T, LAYOUT, TIME, HERE, Image, SHA, TARGET, inv, load_fdes, read, sha

BASE=inv.HERE.parent/'RE-001-node115-clocked-writers'
inv.BASE='42d8fe824841342826eeb21b03cbd50ac9a2ea2e'


def emit(name,rows,summary):
    raw=('\n'.join('\t'.join(map(str,r)) for r in rows)+'\n').encode()
    summary[name]=dict(rows=len(rows)-1,sha256=sha(raw))
    path=HERE/(name+'.tsv.gzip')
    if sys.argv[1:]==['--write']:
        path.write_bytes(gzip.compress(raw,mtime=0))
    else:
        if not (gzip.decompress(path.read_bytes())==raw):
            raise AssertionError()


def sources(reg):
    # Group by the actual compiler body digest recorded in the source locator.
    index=json.loads(inv.pinned('research/byte-windows.json'))
    groups=defaultdict(set)
    addresses={}
    for path in [None]+index['shards']:
        doc=index if path is None else json.loads(inv.pinned(path))
        for w in doc['windows']:
            a=w['start']
            if a not in reg or w['id']!=reg[a]['id']:
                continue
            if not (w['end']==reg[a]['end'] and w['target_body_sha256']==reg[a]['target_body_sha256']):
                raise AssertionError()
            digest=w['source']['body_sha256']
            groups[digest].add(a)
            addresses[a]=digest
    if not (addresses.keys()==reg.keys()):
        raise AssertionError()
    return addresses,groups


def reconcile():
    img=Image(TARGET.read_bytes())
    ends=dict(load_fdes(img.data))
    reg,other=inv.registry(img,ends)
    sources_by_va,groups=sources(reg)
    mapped,entries,literals=inv.mapping(img,ends)
    edges,inc,loc,paths,strings,slots,used,missing,indirect,shape,strict=inv.graph(img,ends,literals)
    counts=json.loads((BASE/'counts.json').read_bytes())
    if not (counts['target']==SHA):
        raise AssertionError()
    raw=gzip.decompress((BASE/'members.tsv.gzip').read_bytes())
    if not (sha(raw)==counts['members_sha256']):
        raise AssertionError()
    prev={int(r['start'],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter='\t')}
    if not (len(prev)==9816):
        raise AssertionError()
    upcasts=json.loads((BASE.parent/'RE-001-node115-error-object-tables/scopes.json').read_bytes())['upcasts']
    for line in upcasts:
        a,pc,base,slot,d=map(lambda s:int(s,16),line)
        if not (img.relative[slot]==d and img.relative[base+40] in (slot,slot-24)):
            raise AssertionError()
        edges[a].add((pc,'upcast',d,slot))
        inc[d].add(a)
        used.add(slot)
    report=dict(target=SHA,snapshot=inv.BASE,outside_full_fde=other,components={})
    rows={}
    for a,r in prev.items():
        if not (ends[a]==int(r['end'],16) and shape[a]==int(r['shape'],16) and strict[a]==int(r['with_targets'],16)):
            raise AssertionError()
        rows[a]=[r['member'],r['basis'],r['comparison'],r['window']]
    # Apply newer registry allocations once. Keep reviewed constants and codec scopes.
    for a,w in reg.items():
        if a in rows:
            if not (not w.get('dependency') and w['component'] in inv.LANE):
                raise AssertionError()
            if rows[a][0]!=w['component']:
                if not (a==0x595aff0 and rows[a][0]=='foundation' and w['component']=='abci'):
                    raise AssertionError()
        elif w.get('dependency') or w['component'] not in inv.LANE or w['component'] in ('constants','serialization'):
            continue
        rows[a]=[w['component'],'registry',inv.status(w),w['id']]
    if not ({a for a,w in reg.items() if w['component'] in inv.LANE and not w.get('dependency') and a not in rows}=={0x268fe60}):
        raise AssertionError()
    if not (0x268fe60 not in entries or 'constants' not in entries[0x268fe60]):
        raise AssertionError()
    if not (rows[0x5a72eb0][2]=='open'):
        raise AssertionError()
    rows[0x5a72eb0][2:]=['extent','consensus-error-fields']
    if not (all(ends[a]<=b for a,b in zip(sorted(rows),sorted(rows)[1:]))):
        raise AssertionError()
    if not (all(a in reg for a in set(LAYOUT)|{TIME} if a!=A)):
        raise AssertionError()
    if not (P in rows and rows[P][0]=='foundation' and A not in reg and A not in rows):
        raise AssertionError()
    if not (inc[A]=={P} and not slots[A] and shape[A]==shape[T] and strict[A]!=strict[T]):
        raise AssertionError()
    if not (sorted(pc for pc,k,d,s in edges[P] if d==A and k=='call')==[0x15491ed,0x1549217]):
        raise AssertionError()
    if not ((A+182,'call',U,0) in edges[A]):
        raise AssertionError()
    if not ((0x14c33c1,'call',P,0) in edges[0x14c3370]):
        raise AssertionError()
    if not ({a for a in ends if shape[a]==shape[A]}=={A,T}):
        raise AssertionError()
    doc=json.loads((HERE/'comparison.json').read_bytes())
    if not (doc['sha256']==SHA):
        raise AssertionError()
    for r in doc['records']:
        a=r['start']
        if not (r['end']==ends[a] and r['target']==read(img,a,ends[a]-a).hex()):
            raise AssertionError()
        if a!=A:
            if not ((reg[a].get('dependency') is None)==(a==P)):
                raise AssertionError()
    supplemental={0x59f6ce0:'serde_core',0x5ab1af0:'serde_json',A:'serde_core'}
    if not (not supplemental.keys() & (reg.keys() | rows.keys())):
        raise AssertionError()
    print('node 115',SHA,inv.BASE)
    relaxed,report["partitions"],pairs=audit(img,ends,shape,strict,groups,rows)
    emit("pairs",pairs,report)
    members=[['start','end','component','basis','comparison','window','shape','with_targets','source_group','group_size',
              'distinct_bindings','branch_only','caller/site/kind/slot','location','string','indirect','unresolved','unused_slots']]
    external=[['caller','site','kind','destination','slot','owner','comparison']]
    frontier=set()
    for c in inv.LANE:
        group=sorted(a for a,r in rows.items() if r[0]==c)
        unknown=set()
        repeated=set()
        divergent=set()
        state=Counter()
        for a in group:
            _,basis,status,window=rows[a]
            state[status]+=1
            siblings=groups[sources_by_va[a]] if a in sources_by_va else set()
            distinct=len({strict[v] for v in siblings})
            if len(siblings)>1:
                repeated.add(a)
            if distinct>1:
                divergent.add(a)
            src=min(inc[a],default=None)
            witness='-'
            if src is not None:
                ip,k,_,slot=min(x for x in edges[src] if x[2]==a)
                witness=f'{src:x}/{ip:x}/{k}/{slot:x}'
            locations=','.join(f'{ip:x}/{v:x}' for ip,v,_ in sorted(loc[a])) or '-'
            text=','.join(f'{ip:x}/{v:x}' for ip,v in sorted(strings[a])) or '-'
            members.append([hex(a),hex(ends[a]),c,basis,status,window,hex(shape[a]),hex(strict[a]),
                            hex(min(siblings)) if siblings else '-',len(siblings),distinct,int(a in relaxed[c]),witness,locations,text,
                            indirect[a],missing[a],len(slots[a]-used)])
            for ip,k,d,slot in sorted(edges[a]):
                w=reg.get(d,{})
                if d in rows:
                    owner,_,comparison,_=rows[d]
                    if owner==c:
                        continue
                elif d in supplemental:
                    owner,comparison=supplemental[d],'supplemental-reloc'
                else:
                    owner=w.get('dependency') or w.get('component','unknown')
                    comparison=inv.status(w)
                if owner=='unknown':
                    unknown.add(d)
                external.append([hex(a),hex(ip),k,hex(d),hex(slot),owner,comparison])
        frontier.update(unknown)
        report['components'][c]=dict(intervals=len(group),bytes=sum(ends[a]-a for a in group),
                comparisons=state,shapes=len({shape[a] for a in group}),with_targets=len({strict[a] for a in group}),
                branch_only=len(relaxed[c]),shared_source=len(repeated),divergent=len(divergent),unallocated=len(unknown),
                unresolved=sum(missing[a] for a in group),indirect=sum(indirect[a] for a in group),
                unused_slots=sum(len(slots[a]-used) for a in group))
        print(c,len(group),sorted(state.items()),'reused',len(repeated),'divergent',len(divergent),'branch_only',len(relaxed[c]),'unknown',len(unknown))
    residual=[['start','end','scope_callers','other_callers','unused_slots','owners','path_or_entry','location','literals']]
    for a in sorted(frontier):
        scoped=inc[a]&rows.keys()
        if not (scoped):
            raise AssertionError()
        residual.append([hex(a),hex(ends[a]),len(scoped),len(inc[a]-scoped),len(slots[a]-used),
                         ','.join(sorted({rows[x][0] for x in scoped})),','.join(sorted(paths[a]|entries[a])) or '-',
                         ','.join(f'{ip:x}/{p:x}/{name}' for ip,p,name in sorted(loc[a])) or '-',
                         ','.join(f'{ip:x}/{p:x}' for ip,p in sorted(strings[a])) or '-'])
    for name,table in [('members',members),('external',external),('frontier',residual)]:
        emit(name,table,report)
    print('all',len(rows),sorted(Counter(r[2] for r in rows.values()).items()),len(external)-1,'external',len(frontier),'unallocated')
    return report


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    expected=json.dumps(reconcile(),indent=2,sort_keys=True)+'\n'
    path=HERE/'counts.json'
    if sys.argv[1:]==['--write']:
        path.write_text(expected)
    else:
        if not (expected==path.read_text()):
            raise AssertionError()
