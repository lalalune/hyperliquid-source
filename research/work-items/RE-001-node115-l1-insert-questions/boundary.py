"""Test six action-wire residuals against the pinned graph and compiled insertions."""
import csv
import sys
import json
from compare import CASES, HERE, own, check, sha, save

sys.path.insert(0,str(HERE.parent/'RE-001-node115-l1-quote-keys'))
import owners as q
from owners import inv


def main():
    im,fdes,rows = own.graph(2)
    ends = dict(fdes)
    check(sha(im.data)==own.SHA,'node')
    inv.BASE = q.BASE
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    current = {a:c for a,(c,k,_) in reg.items()}
    for p,want in [(q.HERE.parent/'RE-001-node115-l1-settled-fields/members.tsv',
                    'a495a7514f57d5c8d60d4b954fb937495c3327549673a3fc34beaa3cb4699dce'),
                   (q.HERE/'delta.tsv','f25bd4a8d74220a921aa2cf373474bdf232171d609db3c57e606a242df65d6d5')]:
        check(sha(p.read_bytes())==want,p)
        with p.open() as stream:
            for r in csv.DictReader(stream,delimiter='\t'):
                a = int(r['start'],16)
                check(ends[a]==int(r['end'],16) and current.setdefault(a,r['owner'])==r['owner'],a)
    roots = {a for a,c in current.items() if c in inv.LANE}
    stops = set(current) | {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
                            0x54ee070,0x54ee690,0x53cad70,0x53cb060}
    print(own.SHA,inv.BASE,digest,len(ends),len(skipped))
    reached = set()
    for c in inv.LANE:
        starts = {a for a in roots if current[a]==c}
        walks = [inv.walk(starts,edges,stops,m).keys()-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0]<=walks[1]<=walks[2],c)
        reached.update(walks[2])
        print(c,len(starts),*map(len,walks))
    check((len(roots),len(reached))==(8749,3146),'baseline')
    print('union',len(roots),len(reached))
    maps = inv.mapped(ends)
    doc = json.loads((HERE/'census.json').read_bytes())
    table = ['start\tend\trole\tcomparison\tfrom\tchildren\toutside']
    for a,(ty,root,seq,copied,*_) in CASES.items():
        check(reg[root]==('vendored-crates','reloc',True) and
              inc[a]=={(seq,'B'),(copied,'B')} and not slots[a],ty)
        paths = doc['callers'][hex(root)]['paths']
        for v in (seq,copied,a):
            check(v not in stops|reached and not slots[v] and not loc[v],hex(v))
            if v!=a:
                check('action_wire_bracketed_residual' in maps[v]['action-wire']
                      and inc[v]=={(root,'B')} and paths[hex(v)]['insert']==hex(a),v)
            check(all(b==a or reg[b][2] for b,k in edges[v]),v)
            kind = 'insert_full' if v==a else 'SeqAccess' if v==seq else 'Copied'
            row = [hex(v),hex(ends[v]),ty+'/'+kind,'reloc' if v==a else 'extent']
            for group in (inc[v],edges[v],outside[v]):
                row.append('|'.join(f'{b:x}:{k}' for b,k in sorted(group)) or '-')
            table.append('\t'.join(row))
    save('boundary.tsv', ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    main()
