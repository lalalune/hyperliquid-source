"""RE-001 #3929. Refresh disjoint component inventories and test the tracker boundary."""
import csv
from collections import Counter, defaultdict
import capstone
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-ownership'))
import inventory as inv
from inventory import check, sha, own

BASE = '4e024ea5ff039784fb443dcaf78f5f0bfa735467'
A = 0x4875820
HELD = {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
        0x54ee070,0x54ee690,0x53cad70,0x53cb060}


def main():
    im, fdes, rows = own.graph(2)
    check(sha(im.data)==own.SHA,'node')
    ends = dict(fdes)
    inv.BASE = BASE
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    print(own.SHA,BASE,digest,len(fdes),len(skipped))
    current = {a:(c,k) for a,(c,k,_) in reg.items()}
    previous = {}
    for suffix in ('fee-visitor/members.tsv','fee-tracker/delta.tsv'):
        path = HERE.parent/('RE-001-node115-l1-'+suffix)
        print(suffix,sha(path.read_bytes()))
        seen = set()
        with path.open() as stream:
            for row in csv.DictReader(stream,delimiter='\t'):
                a = int(row['start'],16)
                check(a not in seen and ends[a]==int(row['end'],16),a)
                seen.add(a)
                previous[a] = row['owner'],row['comparison']
    previous = {a:x for a,x in previous.items() if x[0] in inv.LANE}
    check(len(previous)==8918,len(previous))
    for a,(owner,status) in previous.items():
        if a in current:
            if current[a][0]!=owner:
                print('reassigned',hex(a),owner,current[a])
        else:
            current[a] = (owner,status if status in ('extent','different') else 'open')
    check(A not in current and ends[A]==0x4875da1,'tracker extent')
    check(inc[A]=={(a,'B') for a in (0x484fb00,0x487d520,0x49abeb0,0x4a95b10)}
          and not slots[A] and not loc[A],'tracker callers')
    check((0x6497d28,'struct FeeTracker with 10 elements') in names[0x4a95b10],'tracker name')
    current[A] = ('rust-core','reloc')
    for a,k in sorted(inc[A]):
        print('caller',hex(a),hex(ends[a]),k,current.get(a),sorted(names[a]))
    for a,k in sorted(edges[A]):
        print('callee',hex(a),hex(ends[a]),k,current.get(a))
    stops = set(current)|HELD
    frontier = set()
    reached = defaultdict(set)
    roots = {a for a,(c,k) in current.items() if c in inv.LANE}
    check(all(ends[a]<=b for a,b in zip(sorted(roots),sorted(roots)[1:])), 'overlapping FDEs')
    table = ['owner\tstart\tend\tcomparison\txref\tdata_slots\tlocations\tdecoder']
    pending = ['owner\tstart\tend\tpath\tdepth\tparent\tvia']
    for c in inv.LANE:
        starts = {a for a in roots if current[a][0]==c}
        walks = [inv.walk(starts,edges,stops,m) for m in ('B','BAPV','BAPVT')]
        sets = [w.keys()-stops for w in walks]
        check(sets[0]<=sets[1]<=sets[2],c)
        frontier.update(sets[2])
        print(c,len(starts),sorted(Counter(current[a][1] for a in starts).items()),*map(len,sets))
        for a in sorted(sets[2]):
            reached[a].add(c)
            i = next(j for j,s in enumerate(sets) if a in s)
            depth,b,k = walks[i][a]
            check((a,k) in edges[b] and walks[i][b][0]==depth-1,'predecessor')
            pending.append('\t'.join([c,hex(a),hex(ends[a]),'BFT'[i],str(depth),hex(b),k]))
        for a in sorted(starts):
            links = sorted((current.get(b,('-',))[0]!=c,k[0]=='T',f'{d}{b:x}:{k}')
                           for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
            table.append('\t'.join([c,hex(a),hex(ends[a]),current[a][1],links[0][2] if links else '-',
                                  inv.join(map(hex,slots[a])),inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                                  inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    print('union',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(frontier))
    print('added',len(roots-previous.keys()),'removed',len(previous.keys()-roots))
    print('shared paths',sorted(Counter(len(v) for v in reached.values()).items()))
    unresolved = {a for a in roots if current[a][1] in ('extent','open','different')}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    groups = defaultdict(list)
    for a in sorted(unresolved|frontier):
        i = im.offset(a)
        code = im.data[i:i+ends[a]-a]
        norm,complete = inv.classes.normalize(md,code,a)
        check(complete,hex(a))
        groups[sha(norm)].append(a)
    shapes = ['first_va\tcount\tstart\tlength\tproposed_owner\treachable_from\tlocations\tdecoder']
    twins = [g for g in groups.values() if len(g)>1]
    print('pending',len(unresolved),len(frontier),len(groups),'twins',len(twins),sum(map(len,twins)))
    for group in groups.values():
        for a in group:
            shapes.append('\t'.join([hex(group[0]),str(len(group)),hex(a),str(ends[a]-a),
                                     current.get(a,('-',))[0],inv.join(reached[a]),
                                     inv.join(f'{c}:{p:x}' for c,p in loc[a]),
                                     inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    for name,rows in [('members.tsv',table),('unassigned.tsv',pending),('shapes.tsv',shapes)]:
        out = HERE/name
        buf = ('\n'.join(rows)+'\n').encode()
        if sys.argv[1:]==['--write']:
            out.write_bytes(buf)
        check(out.read_bytes()==buf,name)
        print(name,sha(buf))


if __name__=='__main__':
    main()
