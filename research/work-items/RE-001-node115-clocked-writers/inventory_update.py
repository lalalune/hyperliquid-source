"""Reconcile writer membership with all eight #115 scopes, retaining an external edge ledger."""
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,'research/work-items/RE-001-node115-error-object-tables')
import scopes
from scopes import inv

inv.BASE='b924a526e155a5cdc4aa90a9a8b538c2a60e07cf'


def generate():
    summary,raw=scopes.reconcile()
    if not (summary['target']==inv.SHA):
        raise AssertionError()
    header=raw.decode().splitlines()[0]
    rows={int(r['start'],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter='\t')}
    if not (len(rows)==sum(c['intervals'] for c in summary['components'].values())):
        raise AssertionError()
    img=inv.Image(inv.TARGET.read_bytes())
    ends=dict(inv.load_fdes(img.data))
    reg,outside=inv.registry(img,ends)
    mapped,entries,literals=inv.mapping(img,ends)
    edges,inc,locations,paths,strings,slots,used,missing,indirect,shape,strict=inv.graph(img,ends,literals)
    for a,pc,_,slot,d in summary['upcasts']:
        a,pc,slot,d=map(lambda s:int(s,16),(a,pc,slot,d))
        edges[a].add((pc,'upcast',d,slot))
        used.add(slot)
    doc=scopes.read_bound(HERE/'census.json','1abd756e28abd672d02c76d1413e1caca1ab1bbf1e0c27a51f79a3a623e195b7')
    result_path=HERE/'result.json'
    if not (hashlib.sha256(result_path.read_bytes()).hexdigest()=='932f5870e0bb03063e8d1f8fd092073233f1a516b18f9891a82530eb6e5d0567'):
        raise AssertionError()
    result_probe=json.loads(result_path.read_bytes())
    shared=result_probe['start']
    if not (result_probe['sha256']==inv.SHA and ends[shared]==result_probe['end']):
        raise AssertionError()
    if not (inc[shared]=={0x50e8120,0x50e8540} and shared not in rows and shared not in reg):
        raise AssertionError()
    reg[shared]=dict(dependency='serde_core',raw_equal=False,relocation_qualified=True)
    def add(a,src,pc,basis,state='open',window='-'):
        if not (a not in rows and a not in reg and inc[a]=={src}):
            raise AssertionError()
        if not ((pc,'call',a,0) in edges[src] and 'foundation' in mapped[a]):
            raise AssertionError()
        if not (not slots[a]):
            raise AssertionError()
        loc=','.join(f'{ip:x}/{v:x}' for ip,v,_ in sorted(locations[a])) or '-'
        rows[a]=dict(start=hex(a),end=hex(ends[a]),member='foundation',basis=basis,
            comparison=state,window=window,shape=hex(shape[a]),with_targets=hex(strict[a]),
            caller_site=f'{src:x}/{pc:x}/call/0',location=loc,indirect_sites=str(indirect[a]),
            unresolved_branches=str(missing[a]),unused_slots='0')
    for r in doc['records']:
        a=r['start']
        if not (ends[a]==r['end']):
            raise AssertionError()
        src,b,pc,_=r['caller']
        if not (ends[src]==b):
            raise AssertionError()
        add(a,src,pc,'clocked','reloc',f'node115-foundation-clocked-{a:x}')
        child=r['child']['start']
        if not (ends[child]==r['child']['end']):
            raise AssertionError()
        if child==0x50e50b0:
            if not (rows[child]['member']=='foundation' and rows[child]['comparison']=='reloc'):
                raise AssertionError()
        else:
            add(child,a,a+348,'writer-child','extent')
    # The other two inputs reach the same sink from mempool, without the clocked wrapper.
    for a,pc,parent in [(0x25ed1c0,0x25ed5c4,0x2e098e0),(0x25eeb10,0x25eef17,0x2e1a120)]:
        if not ((pc,'branch_slot',0x14c38a0,0x64e0018) in edges[a]):
            raise AssertionError()
        if not (inc[a]=={parent} and 'consensus' in paths[parent] and a not in rows):
            raise AssertionError()
    if not (all(ends[a]<=b for a,b in zip(sorted(rows),sorted(rows)[1:]))):
        raise AssertionError()
    members=[header]
    ledger=['source\tsite\tkind\tdestination\tslot\towner\tcomparison']
    result=dict(supplemental_serde_core=hex(shared),snapshot=inv.BASE,target=inv.SHA,components={},outside_fde=outside)
    for c in inv.LANE:
        group=sorted(a for a,r in rows.items() if r['member']==c)
        ext=defaultdict(set)
        for a in group:
            members.append('\t'.join(rows[a][col] for col in header.split('\t')))
            for pc,k,d,slot in sorted(edges[a]):
                w=reg.get(d,{})
                owner=rows[d]['member'] if d in rows else (w.get('dependency') or w.get('component','unknown'))
                status=rows[d]['comparison'] if d in rows else inv.status(w)
                if d in rows and owner==c:
                    continue
                ext[owner].add(d)
                ledger.append(f'{a:x}\t{pc:x}\t{k}\t{d:x}\t{slot:x}\t{owner}\t{status}')
        names=('comparison','basis')
        data=dict(intervals=len(group),bytes=sum(ends[a]-a for a in group),
                  shapes=len({shape[a] for a in group}),with_targets=len({strict[a] for a in group}),
                  indirect=sum(indirect[a] for a in group),missing=sum(missing[a] for a in group),
                  unused_slots=sum(len(slots[a]-used) for a in group),
                  external_targets={k:len(v) for k,v in ext.items()},
                  **{key:Counter(rows[a][key] for a in group) for key in names})
        result['components'][c]=data
        print(c,len(group),sorted(data['comparison'].items()),'unknown targets',len(ext['unknown']))
    # Identify every destination absent from both membership and the pinned registry.
    # Do not propagate a single observed caller through an unresolved table slot.
    frontier=['start\tend\tshape\twith_targets\tlead\tcallers_in_scope\tother_callers\tcaller_owners\tunused_slots\tcomponents\tpaths\tliterals']
    unowned={d for a in rows for _,_,d,_ in edges[a] if d not in rows and d not in reg}
    counts=Counter()
    for a in sorted(unowned):
        known={src for src in inc[a] if src in rows}
        other=inc[a]-known
        owners=sorted({rows[src]['member'] for src in known})
        if not (owners):
            raise AssertionError()
        tags=sorted(paths[a]|entries[a])
        unused=slots[a]-used
        if len(tags)>1:
            lead='mixed'
        elif tags:
            lead='agree' if tags==owners else 'path-or-entry'
        elif locations[a]:
            lead='other-location'
        elif other or unused:
            lead='unclosed'
        elif len(owners)>1:
            lead='shared'
        else:
            lead='single-caller-owner'
        counts[lead]+=1
        witnesses=','.join(f'{pc:x}/{v:x}/{path}' for pc,v,path in sorted(locations[a]))
        literals_used=','.join(f'{pc:x}/{v:x}' for pc,v in sorted(strings[a]))
        frontier.append('\t'.join([hex(a),hex(ends[a]),hex(shape[a]),hex(strict[a]),lead,
            str(len(known)),str(len(other)),','.join(owners),str(len(unused)),','.join(tags) or '-',witnesses or '-',literals_used or '-']))
    result['frontier']=counts
    print('distinct unallocated',len(unowned),sorted(counts.items()))
    print(len(rows),'intervals' ,len(ledger)-1,'external edges')
    for name,lines in [('members',members),('external',ledger),('frontier',frontier)]:
        data=('\n'.join(lines)+'\n').encode()
        result[name+'_sha256']=hashlib.sha256(data).hexdigest()
        p=HERE/(name+'.tsv.gzip')
        if sys.argv[1:]==['--write']:
            p.write_bytes(gzip.compress(data,mtime=0))
        else:
            if not (gzip.decompress(p.read_bytes())==data):
                raise AssertionError()
    p=HERE/'counts.json'
    if sys.argv[1:]==['--write']:
        p.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    else:
        if not (json.loads(p.read_bytes())==result):
            raise AssertionError()


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    generate()
