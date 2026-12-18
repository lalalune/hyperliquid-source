"""Recompute distinct lane membership from the preceding inventory and the fee caller."""
import csv
from collections import Counter
from visitor import sys, ROOT, HERE, PREV, A, P, B, DIRECT, own, check, sha, save, json
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-ownership'))
import inventory as inv

BASE = '3c416e953e57aa8c7ba0a4149374e85f716d281f'
HELD = {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
        0x54ee070,0x54ee690,0x53cad70,0x53cb060}


def main():
    im,fdes,rows = own.graph(2)
    check(sha(im.data)==own.SHA,'target')
    ends = dict(fdes)
    inv.BASE = BASE
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    print(own.SHA,BASE,digest,len(fdes),len(skipped))
    current = {a:(c,k) for a,(c,k,_) in reg.items()}
    old = {}
    for path,want in [('settled-fields/members.tsv','a495a7514f57d5c8d60d4b954fb937495c3327549673a3fc34beaa3cb4699dce'),
                      ('quote-keys/delta.tsv','f25bd4a8d74220a921aa2cf373474bdf232171d609db3c57e606a242df65d6d5'),
                      ('oid-pairs/delta.tsv','7933f1cb49879c47c0a1e78ab099e9012ee33330dfc0b3275dc938e6b8b00778')]:
        p = inv.HERE.parent/('RE-001-node115-l1-'+path)
        check(sha(p.read_bytes())==want,path)
        with p.open() as stream:
            for r in csv.DictReader(stream,delimiter='\t'):
                a = int(r['start'],16)
                check(ends[a]==int(r['end'],16),a)
                if r['owner'] in inv.LANE:
                    old[a] = (r['owner'],r.get('comparison',r.get('result')))
                else:
                    old.pop(a,None)
    check(len(old)==8804 and A not in old and A not in reg,'previous')
    for a,(c,k) in old.items():
        current.setdefault(a,(c,k if k in ('different','extent') else 'open'))
    for row in json.loads((PREV/'census.json').read_bytes())['records']:
        a = row['start']
        check(ends[a]==row['end'] and a not in current and row['relocation_qualified'],hex(a))
        current[a] = ('rust-core' if a==0x4856fc0 else 'vendored-crates','reloc')
    check(inc[A]=={(P,'B')} and not slots[A] and (B,'B') in edges[P],'caller')
    check(all((v,'B') in edges[A] and v in reg for v in DIRECT),'helpers')
    chain = [0x49abeb0,0x4a95b10,0x4b28ef0,0x4ee2880,0x4aae500,P,A]
    check(any(t=='struct FeeTracker with 10 elements' for p,t in names[chain[1]]),'FeeTracker')
    for parent,v in zip(chain,chain[1:]):
        check(inc[v]=={(parent,'B')},hex(v))
        print(hex(v),hex(ends[v]),sorted((hex(x),k) for x,k in inc[v]),sorted(names[v]),sorted(loc[v]))
    for v,k in sorted(edges[A]):
        print('callee',hex(v),k,current.get(v))
    current[A] = ('fees','reloc')
    roots = {a for a,(c,k) in current.items() if c in inv.LANE}
    stops = set(current)|HELD
    frontier = set()
    table = ['owner\tstart\tend\tcomparison\txref\tdata_slots\tlocations\tdecoder']
    for c in inv.LANE:
        starts = {a for a in roots if current[a][0]==c}
        walks = [inv.walk(starts,edges,stops,m).keys()-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0]<=walks[1]<=walks[2],c)
        frontier.update(walks[2])
        print(c,len(starts),sorted(Counter(current[a][1] for a in starts).items()),*map(len,walks))
        for a in sorted(starts):
            links = sorted((current.get(b,('-',))[0]!=c,k[0]=='T',f'{d}{b:x}:{k}')
                           for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
            table.append('\t'.join([c,hex(a),hex(ends[a]),current[a][1],'from4b34790:B' if a==A else links[0][2] if links else '-',
                                  inv.join(map(hex,slots[a])),inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                                  inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    print('union',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(frontier))
    print('added',len(roots-old.keys()),'removed',len(old.keys()-roots))
    check(len(table)==len(roots)+1 and all(ends[a]<=b for a,b in zip(sorted(roots),sorted(roots)[1:])),'distinct')
    save('members.tsv', ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    main()
