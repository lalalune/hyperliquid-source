"""Reconcile ten callers, their incoming edges and eight provisional inventories."""
import csv
import json
from collections import Counter
import capstone
from compare_keys import HERE,ROOT,KEYS,own,sha,check,save
import inventory as inv

BASE = 'b3cb0dcbab751c3ec8fcfe678eb7c0809c62bdc7'
FEE = {0x2bfc4e0:0x2bfd360,0x54e46c0:0x54e9610,0x54e50b0:0x54e6510}
FLAGS = {0x2bec9d0:0x2bedcb0,0x54c5f30:0x54c8980,0x54c64a0:0x54c8710}
HELD = {0x2bdf8f0,0x54a9c70,0x54b66b0,0x4469de0}
VISITORS = {0x4841d00,0x47dd5e0,0x483a970,0x4847190,0x48470b0}


def main():
    im,fdes,rows = own.graph(2)
    ends = dict(fdes)
    check(sha(im.data)==own.SHA,'node')
    inv.BASE = BASE
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    print(own.SHA,BASE,digest,len(ends),'excluded',len(skipped))
    prev = HERE.parent/'RE-001-node115-l1-settled-fields/members.tsv'
    check(sha(prev.read_bytes())=='a495a7514f57d5c8d60d4b954fb937495c3327549673a3fc34beaa3cb4699dce','prior')
    old = {}
    with prev.open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            a = int(r['start'],16)
            check(a not in old and ends[a]==int(r['end'],16),a)
            old[a] = r['owner'],r['comparison']
    current = {a:(c,k) for a,(c,k,_) in reg.items()}
    for a,(c,k) in old.items():
        current.setdefault(a,(c,k if k in ('different','extent') or a in VISITORS else 'open'))
    check(KEYS not in current and not slots[KEYS] and not loc[KEYS] and
          inc[KEYS]=={(a,'B') for a in FEE.keys()|FLAGS.keys()|HELD},'incoming')
    check({v for v,k in edges[KEYS]}=={0x37c3570,0x43bd910,0x635de30,0x6355830,0x141e264}
          and all(reg[v][2] for v,k in edges[KEYS]),'dependency children')
    print('collector',hex(KEYS),sorted((hex(v),reg[v][0]) for v,k in edges[KEYS]),
          'outside',sorted((hex(v),k) for v,k in outside[KEYS]))
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    def body(a):
        off = im.offset(a)
        return im.data[off:off+ends[a]-a]
    def sites(a,v):
        return [(hex(pc),body(a)[pc-a:pc-a+n].hex())
                for pc,n,m,x in md.disasm_lite(body(a),a) if m=='call' and x==hex(v)]
    report = []
    for a,k in sorted(inc[KEYS]):
        call, = sites(a,KEYS)
        item = dict(start=hex(a),end=hex(ends[a]),sha256=sha(body(a)),call=call,
                    callers=sorted([hex(b),t] for b,t in inc[a]),
                    slots=sorted(map(hex,slots[a])),locations=sorted([c,hex(v)] for c,v in loc[a]),
                    first_party=sorted([hex(b),reg[b][0],t] for b,t in edges[a] if b in reg and not reg[b][2]))
        if a in HELD:
            item['owner'] = 'held'
        else:
            parent = (FEE|FLAGS)[a]
            check((parent,'B') in inc[a] and not slots[a],hex(a))
            item['parent_sites'] = sites(parent,a)
            check(item['parent_sites'],hex(parent))
            print('parent',reg.get(parent),sorted((hex(b),t) for b,t in edges[a] if b in (0x3c49220,0x3bf61d0,0x3c49360,0x4217e60,0x446bdd0,0x3bf4fa0)))
            if a in FEE:
                check(ends[a]-a==2541 and int(call[0],16)-a==0x26b and
                      loc[a]=={('assets',0x64768d8)} and
                      all((v,'B') in edges[a] for v in (0x3c49360,0x4217e60,0x446bdd0,0x3bf4fa0)),hex(a))
            else:
                check(reg[parent][0]=='assets' and not reg[parent][2] and
                      loc[a]=={('assets',0x64768d8),('assets',0x6476a30)} and
                      (0x3c49220,'A') in edges[a] and (0x3bf61d0,'B') in edges[a],hex(a))
            check(current.setdefault(a,('assets','open'))==('assets','open'),hex(a))
            item['owner'] = 'assets'
        report.append(item)
        print(item['start'],item['end'],call,item['owner'],item.get('parent_sites'))
    def diff(a,b):
        out = []
        for (p,n,m,x),(q,l,k,y) in zip(md.disasm_lite(body(a),a),md.disasm_lite(body(b),b),strict=True):
            check((p-a,n,m)==(q-b,l,k),hex(p))
            if x!=y and 'rip' not in x and not m.startswith('j') and m!='call':
                out.append([p-a,m,x,y])
        return out
    offsets = diff(0x54e46c0,0x54e50b0)
    check([x[0] for x in offsets]==[1667,1698],'fee offsets')
    print('fee operands',offsets)
    save('callers.json',(json.dumps(dict(sha256=own.SHA,callers=report,fee_offsets=offsets),indent=2, sort_keys=True)+'\n').encode())
    roots = {a for a,(c,k) in current.items() if c in inv.LANE}
    stops = set(current) | {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
                            0x54ee070,0x54ee690,0x53cad70,0x53cb060}
    reached = set()
    for c in inv.LANE:
        starts = {a for a in roots if current[a][0]==c}
        walks = [set(inv.walk(starts,edges,stops,m))-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0]<=walks[1]<=walks[2],c)
        reached.update(walks[2])
        print(c,len(starts),sorted(Counter(current[a][1] for a in starts).items()),
              'reachable',*map(len,walks), 'includes collector', KEYS in walks[2])
    check(KEYS in reached and KEYS not in roots,'boundary')
    reached.remove(KEYS)
    print('all',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(reached))
    table = ['start\tend\told_owner\told_result\towner\tresult\tbasis\txref']
    for a in sorted(roots|old.keys()|{KEYS}):
        before = old.get(a,('-','-'))
        after = current.get(a,('rust-alloc','reloc'))
        if before!=after:
            link = min((f'{b:x}:{k}' for b,k in inc[a]),default='-')
            if a in FEE or a in FLAGS:
                link = f'{(FEE|FLAGS)[a]:x}:B'
            table.append('\t'.join([hex(a),hex(ends[a]),*before,*after,
                        'catalogue' if a in reg else 'collector' if a==KEYS else 'caller',link]))
    save('delta.tsv', ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    main()
