"""Reconcile primary Error and secondary Display slots against the #115 catalogue."""
from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys

sys.path.insert(0,'research/work-items/RE-001-node115-eight-way-closure')
from scan import Image, TARGET, SHA, load_fdes

BASE='e6b87194d850e790d01aad51d643b11f6ec23987'
LANE='foundation serialization storage transport node-runtime consensus abci constants'.split()
ROLES={0:'drop',24:'Debug',32:'Display',48:'source',56:'type_id',64:'description',72:'cause',80:'provide'}
HERE=Path(__file__).resolve().parent


def census():
    image=Image(TARGET.read_bytes())
    if not (hashlib.sha256(image.data).hexdigest()==SHA):
        raise AssertionError()
    ends=dict(load_fdes(image.data))
    rel=image.relative
    def read(a,n):
        off=image.offset(a)
        return image.data[off:off+n]
    def method(a):
        if ends.get(a)!=a+14:
            return
        body=read(a,14)
        if body[:6]+body[10:]!=bytes.fromhex('4889f80f10050f1107c3'):
            return
        ident=a+10+struct.unpack_from('<i',body,6)[0]
        if image.within(ident,'.rodata') and image.within(ident+15,'.rodata'):
            return ident
    def secondary(b,u):
        return (u and u!=b and image.within(u,'.data.rel.ro') and
                read(u,24)==read(b,24) and rel.get(u)==rel.get(b) and
                rel.get(u+24)==rel[b+32] and u+8 not in rel and u+16 not in rel)
    ids={a:key for a in ends if (key:=method(a)) is not None}
    groups=defaultdict(list)
    uses=defaultdict(list)
    for s,a in sorted(rel.items()):
        if a not in ids or not image.within(s,'.data.rel.ro'):
            continue
        b=s-56
        if b%8 or not image.within(b,'.data.rel.ro') or b+8 in rel or b+16 in rel:
            continue
        drop,size,align=struct.unpack('<QQQ',read(b,24))
        if drop or (b in rel and rel[b] not in ends) or not align or align&(align-1) or size%align:
            continue
        if not all(rel.get(b+i) in ends for i in ROLES if i):
            continue
        u=rel.get(b+40)
        if not secondary(b,u):
            continue
        key=read(ids[a],16).hex()
        groups[key].append([hex(b),hex(u),hex(ids[a]),size,align])
        for off,name in ROLES.items():
            if b+off in rel:
                uses[rel[b+off]].append([hex(b+off),name])
        for off,name in [(0,'drop'),(24,'Display')]:
            if u+off in rel:
                uses[rel[u+off]].append([hex(u+off),name])
    if not (not secondary(0x64094b8,0x64bebc8)):
        raise AssertionError()
    if not (not secondary(0x64bebe8,0x6409498)):
        raise AssertionError()
    if not (not secondary(0x64bebe8,0x64bebc8+8)):
        raise AssertionError()
    if not ({int(v[0],16) for v in groups['67ca9ee6b1fdc2c5df25dc7b1896b99d']}=={0x64094b8,0x64bebe8}):
        raise AssertionError()
    parents=defaultdict(set)
    cache=Path('work/eight-refs.jsonl')
    if not (hashlib.sha256(cache.read_bytes()).hexdigest()=='90f6ab9ce04dfd9361fbd1aa3316416f9b48bbbc47bf4f7ddabb6233c29de40e'):
        raise AssertionError()
    tables={int(x,16) for g in groups.values() for row in g for x in row[:2]}
    with cache.open() as stream:
        if not (json.loads(next(stream))[0]==SHA):
            raise AssertionError()
        for line in stream:
            a,b,_,refs=json.loads(line)
            for off,kind,dest in refs:
                if kind=='mem':
                    dest=rel.get(dest)
                if kind in ('lea','mem') and dest in tables:
                    parents[hex(dest)].add((hex(a),hex(a+off),kind))
    if not (('0x16bffa0','0x16c04e1','lea') in parents['0x64094b8']):
        raise AssertionError()
    if not (('0x5bd74a0','0x5bd784a','lea') in parents['0x64bebe8']):
        raise AssertionError()
    doc=json.loads(subprocess.check_output(['git','show',BASE+':research/catalogue/byte-coverage.json']))
    reg={}
    for row in doc['windows']+doc['extent_mismatches']:
        a,b=row['start'],row['end']
        if row['target']=='node115' and a in uses and b==ends[a]:
            if not (a not in reg and hashlib.sha256(read(a,b-a)).hexdigest()==row['target_body_sha256']):
                raise AssertionError()
            reg[a]=row
    records=[]
    counts=Counter()
    lane=[]
    for a,sites in sorted(uses.items()):
        row=reg.get(a,{})
        status=('open' if not row else 'extent' if row.get('comparison_mode')=='extent-mismatch'
                else 'raw' if row['raw_equal'] else 'reloc' if row['relocation_qualified'] else 'different')
        counts[status]+=1
        if row.get('component') in LANE and not row.get('dependency'):
            lane.append(a)
        records.append([hex(a),hex(ends[a]),status,row.get('component'),row.get('dependency'),
                        row.get('id'),sorted(set(map(tuple,sites)))])
    if not (lane==[0x14cace0,0x16d4180,0x2a00bb0,0x5bd79f0] and reg[0x16ba050]['dependency']=='rust-core'):
        raise AssertionError()
    print('TypeId load FDEs',len(ids),'IDs in table pairs',len(groups),'primary tables',sum(map(len,groups.values())),
          'distinct table addresses',len(tables),'with references',len(parents))
    print('unique FDEs',len(records),'bytes',sum(ends[a]-a for a in uses),sorted(counts.items()))
    print('lane first-party entries',[hex(x) for x in lane])
    return dict(sha256=SHA,base=BASE,groups=groups,parents={k:sorted(v) for k,v in parents.items()},
                members=records,counts=counts)


if __name__=='__main__':
    data=(json.dumps(census(),separators=(',',':'),sort_keys=True)+'\n').encode()
    path=HERE/'tables.json'
    if sys.argv[1:]==['--write']:
        path.write_bytes(data)
    else:
        if not (path.read_bytes()==data):
            raise AssertionError()
