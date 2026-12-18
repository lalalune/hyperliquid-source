"""Replay lane inventory against current registered owners, holding unresolved paths apart."""
import csv
import json
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-ownership'))
import inventory as inv
from inventory import check, sha, own

BASE = 'e1cf747173dda7648ed884e77fa888f3f2e70a51'
PREV = HERE.parent/'RE-001-node115-l1-fee-visitor/members.tsv'
A = 0x4a95b10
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
    with PREV.open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            a = int(r['start'],16)
            check(a not in old and ends[a]==int(r['end'],16),a)
            old[a] = (r['owner'],r['comparison'])
            current.setdefault(a,(r['owner'],r['comparison'] if r['comparison'] in ('extent','different') else 'open'))
    check(len(old)==8855 and A not in current and ends[A]==0x4a992c3,'baseline')
    check(inc[A]=={(0x49abeb0,'B')} and not slots[A] and not loc[A],'caller')
    check((0x6497d28,'struct FeeTracker with 10 elements') in names[A],'name')
    for a in (A,0x4a06570,0x48c18d0):
        check(a not in current,hex(a))
        current[a] = ('vendored-crates','reloc')
    from read_fee import compare, dest
    doc = json.loads((HERE/'census.json').read_bytes())
    def body(a):
        return im.data[im.offset(a):im.offset(a)+ends[a]-a]
    check(doc['sha256']==own.SHA,'census')
    for r in doc['records']:
        check(current[r['start']]==('vendored-crates','reloc') and
              r['target_hex']==body(r['start']).hex() and r['relocation_qualified'],'registry scope')
    user = doc['records'][1]['bindings']
    for v,j in [(0x451b950,'0x4d44870'),(0x36a5440,'0x5497a80'),(0x2f95c80,'0x47e8480')]:
        r = user[j]
        check(compare(bytes.fromhex(r['source_hex']),body(v),r['relocations'])['relocation_qualified'],j)
        print('held helper',hex(v),j,len(body(v)),sha(body(v)))
    check(dest(body(0x451b950),0x451b950,183)==0x31d8560,'trial call')
    for a,table in [(0x31d8560,0x6d79ec),(0x48c18d0,0x80b1e4)]:
        fields = [dest(body(a),a,i) for i in (137,168,199,522,553,577)]
        print('trial',hex(a),len(body(a)),sha(body(a)),list(map(hex,fields)))
        check(fields==[table,0x64e34b0,table+900,table+972,0x64e34b8,table+1872],hex(a))
    for a,r in zip((0x30673b0,0x31d8560),doc['records'][1:],strict=True):
        result = compare(bytes.fromhex(r['source_hex']),body(a),r['relocations'])
        check(result['relocation_qualified'] and len(body(a))==r['end']-r['start'],hex(a))
        drops = [int(i) for i,x in r['targets'].items() if x=='0x48736b0']
        check(len(drops)==6 and all(dest(body(a),a,i)==0x30273d0 for i in drops),hex(a))
        print('held',hex(a),sha(body(a)),result['raw_equal_bytes'],result['non_relocation_bytes'],drops)
    check(body(0x30273d0)[25:29].hex()=='4883c708' and
          body(0x48736b0)[25:29].hex()=='488b7f08','add versus load')
    # The prior fees extent failures were readers owned by rmp-serde.
    for user,opt,trial,visitor in [(0x30673b0,0x451b950,0x31d8560,0x2f919a0),
                                  (0x4a06570,0x4d44870,0x48c18d0,0x47e43a0)]:
        check(inc[opt]=={(user,'B')} and inc[trial]=={(opt,'B')} and
              (visitor,'B') in edges[trial] and any(t=='struct FeeTrial with 3 elements'
              for _,t in names[trial]),hex(trial))
        check(current[opt][0]=='vendored-crates',hex(opt))
    for a in (0x30673b0,0x31d8560):
        check(old[a]==current[a]==('fees','extent') and a not in reg,hex(a))
        current[a] = ('vendored-crates','held')
    for a in (A,0x4a06570,0x30673b0,0x31d8560,0x451b950,0x48c18d0,0x4875820,0x47e5be0,0x5470890,0x5470fa0):
        print(hex(a),hex(ends[a]),current.get(a),sorted((hex(x),k) for x,k in inc[a]),
              sorted(names[a]),sorted(loc[a]),sorted(map(hex,slots[a])))
    for v,k in sorted(edges[A]):
        print('callee',hex(v),k,current.get(v))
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
            if old.get(a)==current[a]:
                continue
            links = sorted((current.get(b,('-',))[0]!=c,k[0]=='T',f'{d}{b:x}:{k}')
                           for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
            table.append('\t'.join([c,hex(a),hex(ends[a]),current[a][1],links[0][2] if links else '-',
                                  inv.join(map(hex,slots[a])),inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                                  inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    for a in sorted(old.keys()-roots):
        print('removed',hex(a),old[a],current[a])
        table.append('\t'.join([current[a][0],hex(a),hex(ends[a]),current[a][1],f'from{min(inc[a])[0]:x}:B',
                                inv.join(map(hex,slots[a])),inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                                inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    print('union',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(frontier))
    print('added',len(roots-old.keys()),'removed',len(old.keys()-roots),'changes',len(table)-1)
    check(all(ends[a]<=b for a,b in zip(sorted(roots),sorted(roots)[1:])),'distinct')
    out = HERE/'delta.tsv'
    buf = ('\n'.join(table)+'\n').encode()
    if sys.argv[1:]==['--write']:
        out.write_bytes(buf)
    check(out.read_bytes()==buf,'delta')
    print(sha(PREV.read_bytes()),sha(buf))


if __name__=='__main__':
    main()
