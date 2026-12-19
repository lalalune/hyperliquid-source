"""RE-001 #3929. Reconcile ownership, keeping consumers and shared code separate."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
sys.path.insert(0,str(BASE/'RE-001-node115-l1-tracker-drop'))
from inventory_drop import HELD, inv, own, sha, check
sys.path.insert(0,str(BASE/'RE-001-node115-l1-order-writers'))
from orders import cross_collectors

SNAPSHOT = '3cacac2966956ef550cb286e82f4965cff4adae5'
TARGETS = {0x4216900: (0x41fac70,0x4229370,0x6482f58,'BookOrder'),
           0x4217050: (0x41fac70,0x4229370,0x6482df8,'BookOrder'),
           0x4217720: (0x41fbb80,0x4229970,0x6483378,'PerpData')}


def previous(ends):
    prior = {}
    for source in ('tracker-drop/members.tsv','cancel-routes/delta.tsv',
                   'order-writers/updates.tsv','order-writers/delta.tsv','quantity-json/delta.tsv'):
        path = BASE/('RE-001-node115-l1-'+source)
        with path.open() as stream:
            for r in csv.DictReader(stream,delimiter='\t'):
                a = int(r['start'],16)
                check(ends[a]==int(r['end'],16),hex(a))
                if r['owner'] in inv.LANE:
                    prior[a] = r['owner'],r['comparison']
    check(len(prior)==9059,'previous snapshot')
    return prior


def save(name,rows):
    buf = ('\n'.join(rows)+'\n').encode()
    out = HERE/name
    if '--write' in sys.argv:
        out.write_bytes(buf)
    check(out.read_bytes()==buf,name)
    print(name,len(rows)-1,sha(buf))


def replay(im,fdes,rows):
    ends = dict(fdes)
    record = json.loads((HERE/'comparison.json').read_bytes())
    check(sha(im.data)==own.SHA==record['target'],'target')
    prior = previous(ends)
    inv.BASE = SNAPSHOT
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    maps = inv.mapped(ends)
    print(own.SHA,SNAPSHOT,digest,len(ends),len(reg),len(skipped))
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True

    def body(a):
        i = im.offset(a)
        return im.data[i:i+ends[a]-a]

    current = {a:(c,k) for a,(c,k,dep) in reg.items() if c in inv.LANE and not dep}
    for a,x in prior.items():
        if a not in reg:
            check(x[1] in ('open','different','extent'),hex(a))
            current[a] = x
    check(set(map(int,record['readers']))==set(TARGETS),'reader set')
    for h in record['helpers']:
        a = h['start']
        check(h['end']==ends[a] and bytes.fromhex(h['target'])==body(a)
              and reg[a][0] in ('assets','vendored-crates'),'helper')
    witnesses = ['reader\tparent\tparent_end\towner\tcall_sites\tdecoder']
    for a,(e,f,table,label) in TARGETS.items():
        r = record['readers'][str(a)]
        check(a not in current and a not in reg and ends[a]==r['end'] and body(a).hex()==r['target']
              and len(bytes.fromhex(r['code']))!=len(body(a)),hex(a))
        check(not loc[a] and not slots[a] and all(k=='B' for p,k in inc[a]),'incoming')
        check({b for b,k in inc[e]}=={b for b,v in TARGETS.items() if e==v[0]},'error users')
        check((e,'B') in edges[a] and (f,f'V{table:x}+18') in edges[a] and table+24 in slots[f],
              'paired evidence')
        cohort = {b for b,k in inc[f] if k==f'V{table:x}+18'}
        check(len(cohort)==10 and a in cohort and
              Counter(reg[b][0] for b in cohort-{a})=={'assets':1,'vendored-crates':8},'table consumers')
        check(any(current.get(p,('-',))[0]=='orderbook' and any(t.startswith('struct '+label+' ')
                  for _,t in names[p]) for p,k in inc[a]),'named caller')
        n = 0
        for p,k in sorted(inc[a]):
            sites = [hex(i.address) for i in md.disasm(body(p),p)
                     if i.mnemonic in ('call','jmp') and i.op_str==hex(a)]
            check(sites,hex(p))
            n += len(sites)
            witnesses.append('\t'.join([hex(a),hex(p),hex(ends[p]),reg.get(p,('-',))[0],
                        ','.join(sites),inv.join(t for _,t in names[p])]))
        print('reader',hex(a),len(inc[a]),n,'edges',len(edges[a]),'users',*map(hex,sorted(cohort)))
        current[a] = 'assets','extent'
    save('callers.tsv',witnesses)
    check(all(ends[a]<=b for a,b in zip(sorted(current),sorted(current)[1:])), 'overlap')
    check(not any(reg[a][2] for a in current.keys() & reg.keys()),'dependency counted')
    print('new',len(current.keys()-prior.keys()),'removed',len(prior.keys()-current.keys()),
          'changed',sum(prior[a]!=current[a] for a in prior.keys() & current.keys()))
    stops = set(reg)|set(current)|HELD
    reached = defaultdict(list)
    for c in inv.LANE+['union']:
        roots = {a for a,(x,k) in current.items() if c in (x,'union')}
        kinds = Counter(current[a][1] for a in roots)
        walks = [inv.walk(roots,edges,stops,k) for k in ('B','BAPV','BAPVT')]
        opened = [set(w)-stops for w in walks]
        check(opened[0]<=opened[1]<=opened[2],c)
        print(c,len(roots),len(roots)-kinds['open'],sorted(kinds.items()),'reachable',*map(len,opened))
        if c=='union':
            check(set(reached)==opened[2],'union')
            break
        for a in opened[2]:
            i = next(i for i,x in enumerate(opened) if a in x)
            depth,b,k = walks[i][a]
            check((a,k) in edges[b] and walks[i][b][0]==depth-1,'path')
            reached[a].append(f'{c}:{"BFT"[i]}{depth}:{b:x}:{k}')
    print('shared',sum(len(x)>1 for x in reached.values()),
          'mapped outside walk',len(maps.keys()-stops-reached.keys()))
    crossings = cross_collectors(current,reg,stops,edges,inc,loc,names,slots,ends,reached)
    save('crossings.tsv',crossings.splitlines())
    extra = {int(row.split('\t')[0],16) for row in crossings.splitlines()[1:]}
    print('unresolved including mapped and vendor paths',len((maps.keys()-stops)|extra|set(reached)))
    print('off FDE',sorted(Counter('.plt' if im.within(x,'.plt') else 'other'
          for a in current for x,k in outside[a]).items()))
    members = ['owner\tstart\tend\tcomparison\tsource\tprevious\txref\tslots\tlocations\tdecoder\tmap']
    pending = ['start\tend\tpaths\txref\tslots\tlocations\tdecoder\tmap']
    changes = ['start\tend\tprior\tcurrent\txref\tslots\tlocations\tdecoder\tmap']
    for a in sorted(set(current)|set(prior)|set(reached)|(maps.keys()-stops)):
        before = '/'.join(prior.get(a,('-',)))
        owner,kind = current[a] if a in current else reg.get(a,('-','-',False))[:2]
        refs = sorted((current.get(b,('-',))[0]!=owner,k[0]=='T',f'{d}{b:x}:{k}')
                      for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
        info = [refs[0][2] if refs else '-',inv.join(map(hex,slots[a])),
                inv.join(f'{c}:{p:x}' for c,p in loc[a]),inv.join(f'{p:x}:{t}' for p,t in names[a]),
                inv.join(f'{c}:{k}' for c,k in maps.get(a,{}).items())]
        extent = [hex(a),hex(ends[a])]
        if a in current:
            basis = 'registry' if a in reg else 'typed' if a in TARGETS else 'prior'
            members.append('\t'.join([owner,*extent,kind,basis,before,*info]))
        elif a not in reg:
            pending.append('\t'.join([*extent,inv.join(reached[a]),*info]))
        if a in prior and prior[a]!=(owner,kind):
            changes.append('\t'.join([*extent,before,owner+'/'+kind,*info]))
    save('members.tsv',members)
    save('pending.tsv',pending)
    save('changes.tsv',changes)


if __name__=='__main__':
    replay(*own.graph(2))
