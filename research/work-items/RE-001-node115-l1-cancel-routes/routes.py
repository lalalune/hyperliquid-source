"""Check all incoming references and replay the two-row orderbook allocation delta."""
import csv
from pathlib import Path
import sys
from collections import Counter

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-l1-tracker-drop')
sys.path.insert(0,str(BASE.resolve()))
from inventory_drop import own, inv, check, sha
from cancel import CASES
import json


def main():
    im,fdes,rows = own.graph(2)
    check(sha(im.data)==own.SHA,'target')
    ends = dict(fdes)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    members = {}
    path = BASE/'members.tsv'
    print(own.SHA,sha(path.read_bytes()))
    with path.open() as f:
        for row in csv.DictReader(f,delimiter='\t'):
            a = int(row['start'],16)
            check(a not in members and ends[a]==int(row['end'],16),'member')
            members[a] = row['owner'],row['comparison']
    check(len(members)==8983 and members[0x2d34fc0]==('orderbook','open')
          and 0x2d34a60 not in members,'baseline')
    doc = json.loads((HERE/'windows.json').read_bytes())
    check(doc['target']['sha256']==own.SHA,'comparison')
    delta = ['owner\tstart\tend\tcomparison\txref\tdata_slots\tlocations\tdecoder']
    for (a,(route,live,alt,finish,take,sibling,off,parents)),w in zip(CASES.items(),doc['windows'],strict=True):
        check(inc[a]=={(x,'B') for x,_ in parents} and not slots[a] and not loc[a],hex(a))
        check(all((x,'B') in edges[a] for x in (live,alt,finish,0x24c55a0)),route)
        check((take,'B') in edges[finish] and all(members[x][0]=='orderbook' for x in (live,alt)),route)
        start = im.offset(a)
        check(w['start']==a and w['end']==ends[a] and
              w['target_body_sha256']==sha(im.data[start:start+ends[a]-a]),route)
        print(route,hex(a),[(hex(x),members.get(x)) for x,_ in parents],
              [(hex(x),members.get(x)) for x in (live,alt,finish,take)])
        members[a] = 'orderbook','reloc'
        delta.append(f'orderbook\t{a:#x}\t{ends[a]:#x}\treloc\tfrom{parents[0][0]:x}:B\t-\t-\t-')
    check(all(ends[a]<=b for a,b in zip(sorted(members),sorted(members)[1:])),'intersection')
    print(len(members),sorted(Counter(k for _,k in members.values()).items()))
    print('orderbook',sorted(Counter(k for c,k in members.values() if c=='orderbook').items()))
    data = ('\n'.join(delta)+'\n').encode()
    path = HERE/'delta.tsv'
    if '--write' in sys.argv:
        path.write_bytes(data)
    check(path.read_bytes()==data,'delta')
    print(sha(data))


if __name__=='__main__':
    main()
