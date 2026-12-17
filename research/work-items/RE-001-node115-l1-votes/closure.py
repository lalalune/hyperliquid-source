"""Reconcile eight FDE sets and retain the full boundary of the deposit vote family."""
import capstone
import csv
import gzip
import json
import subprocess
from collections import Counter
from io import StringIO

from votes import HERE, ROOT, own, sha, check, save, PAIRS, ADD, CREDIT, KEY
import inventory as inv

REV = 'b7fb7a07e17100fcde8a42fc8f0ef85c947f6a77'
PARENT = HERE.parent/'RE-001-node115-l1-envelope'
LINK = 0x2cfe960


def review():
    raw = subprocess.check_output(['git','show',REV+':research/work-items/RE-001-node115-function-owners/owners.tsv.gz'],cwd=ROOT)
    if raw.startswith(b'version '):
        digest = raw.split(b'sha256:')[1].splitlines()[0].decode()
        raw = (HERE.parent/'RE-001-node115-function-owners/owners.tsv.gz').read_bytes()
        if sha(raw)!=digest:
            cache = subprocess.check_output(['git','rev-parse','--git-path','lfs/objects'],cwd=ROOT,text=True).strip()
            raw = (ROOT/cache/digest[:2]/digest[2:4]/digest).read_bytes()
        check(sha(raw)==digest,'LFS snapshot')
    return {int(r['start_va'],16):r for r in csv.DictReader(StringIO(gzip.decompress(raw).decode()),delimiter='\t')}


def run(im,ranges,rows):
    ends = dict(ranges)
    inv.BASE = REV
    catalogue,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    leads = review()
    paths = im.locations()
    old, new = {}, {}
    with (PARENT/'members.tsv').open() as f:
        for r in csv.DictReader(f,delimiter='\t'):
            a = int(r['start'],16)
            check(a not in old and ends[a]==int(r['end'],16),r)
            old[a] = r['owner'],r['comparison']
    check(len(old)==8432 and old[LINK]==('action-dispatch','open'),'parent')
    prior_only = {a for a,(_,status) in old.items() if a not in catalogue and status!='open'}
    check(prior_only=={0x41c9b70,0x41cad80,0x3896d80,0x3cc5bd0,0x59230d0,0x5923510,
                       0x46dd780,0x3674a40,0x3ddbb40,0x38dfb50,0x30673b0,0x31d8560},
          sorted(map(hex,prior_only)))
    new.update(old)
    for a,(component,status,dep) in catalogue.items():
        new[a] = component,status
    link = json.loads((HERE.parent/'RE-001-node115-l1-direct-link/comparison.json').read_bytes())
    rec = link['records'][0]
    check(rec['start']==LINK and rec['end']==ends[LINK] and rec['relocation_qualified']
          and rec['target_body_sha256']==sha(im.data[im.offset(LINK):im.offset(LINK)+704]),'link')
    new[LINK] = 'action-dispatch','reloc'
    # Retain the dependency and runtime cuts of the parent traversal.
    env = json.loads((PARENT/'comparison.json').read_bytes())
    for r,c in zip(env['records'][2:7],['vendored-crates']*3+['node-runtime']*2,strict=True):
        if r['start'] not in catalogue:
            new[r['start']] = c,'reloc'
    votes = json.loads((HERE/'comparison.json').read_bytes())
    check(votes['sha256']==own.SHA and len(votes['records'])==6,'votes')
    keys = {pair[0] for pair in PAIRS.values()}
    addresses = {pair[1] for pair in PAIRS.values()}
    finishes = {pair[5] for pair in PAIRS.values()}
    check({r['start'] for r in votes['records']}==keys|addresses,'pairs')
    for a in keys:
        check(new[a]==('action-dispatch','open'),a)
        new[a] = 'action-dispatch','different'
    for a in addresses:
        check(new[a][0]=='action-dispatch' and new[a][1] in ('raw','reloc'),a)
    check(new[KEY][0]=='staking','validator key')
    def callers(a,expected):
        check(inc[a]=={(b,'B') for b in expected} and not slots[a],hex(a))
    callers(ADD,keys|addresses)
    callers(CREDIT,finishes)
    for key,addr,router,kw,aw,finish,other in PAIRS.values():
        callers(key,{kw,router})
        callers(addr,{aw,router})
        callers(finish,{key,addr,other})
        check(edges[key]=={(b,'B') for b in (KEY,ADD,finish)} and
              edges[addr]==edges[key]-{(KEY,'B')} and (CREDIT,'B') in edges[finish],router)
        check({k for k,_ in loc[finish]}=={'assets','dex-registry'},finish)
        check({(0x43cce10,'V648c598+18'),(0x44e0810,'V648c5f8+0'),
               (0x46ef6d0,'V648c5f8+18')}<=edges[finish],finish)
    # Retain every direct rel32 call site into the six roots, not just caller FDEs.
    sites = {}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for a in sorted(keys|addresses):
        sites[hex(a)] = []
        for caller,tag in sorted(inc[a]):
            code = im.data[im.offset(caller):im.offset(caller)+ends[caller]-caller]
            hits = [(pc,code[pc-caller:pc-caller+n]) for pc,n,op,args in md.disasm_lite(code,caller)
                    if op=='call' and args==hex(a)]
            check(hits and all(len(b)==5 and b[0]==232 for _,b in hits),hex(caller))
            sites[hex(a)].extend([hex(caller),hex(pc),b.hex()] for pc,b in hits)
    boundary = {}
    def links(items):
        return sorted([tag,hex(b),new.get(b,('-','-'))[0]] for b,tag in items)
    for a in sorted(keys|addresses|finishes|{KEY,CREDIT,ADD}):
        boundary[hex(a)] = dict(end=hex(ends[a]),snapshot=new.get(a),lead=leads[a]['owner'],
            rule=leads[a]['rule'],incoming=links(inc[a]),outgoing=links(edges[a]),
            non_fde=links(outside[a]),data=sorted(map(hex,slots[a])),
            locations=sorted([hex(p),c,paths[p]] for c,p in loc[a]))
    members = {a for a,(c,_) in new.items() if c in inv.LANE}
    check(not members & (finishes|{KEY,CREDIT,ADD}),'double counting')
    # Compute normalized groups by unique FDE, without assigning by similarity.
    md.detail = True
    groups = {}
    shapes = {}
    for a in sorted(members):
        body = im.data[im.offset(a):im.offset(a)+ends[a]-a]
        norm,done = inv.classes.normalize(md,body,a)
        check(done,hex(a))
        shapes[a] = groups.setdefault(sha(norm),a)
    check(all(shapes[x]==shapes[y]!=shapes[z] for x,y,z in
              [tuple(pair[i] for pair in PAIRS.values()) for i in (0,1)]),'twin groups')
    delta = ['start\tend\tprior\tprior_comparison\towner\tcomparison\tshape\tlead\txref\tdata_slots\tlocations\tdecoder']
    for a in sorted(members|set(old)):
        c,status = new[a]
        check(ends[a]==int(leads[a]['end_va'],16),a)
        if old.get(a)==new[a]:
            continue
        refs = sorted((new.get(b,('',))[0]!=c,tag.startswith('T'),f'{prefix}{b:x}:{tag}')
                      for prefix,g in [('from',inc),('to',edges)] for b,tag in g[a] if a!=b)
        delta.append('\t'.join([hex(a),hex(ends[a]),*old.get(a,('-','-')),c,status,hex(shapes[a]),
                    leads[a]['owner'] or '-',refs[0][2] if refs else '-',inv.join(map(hex,slots[a])),
                    inv.join(f'{k}:{p:x}' for k,p in loc[a]),inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    # A vote edge into bridge state is an explicit handoff. Report the sensitivity too.
    cuts = {0x451b950,0x3d526f0,0x46dd7b0}
    stops = set(new)|cuts
    handoffs = finishes|{ADD,CREDIT}
    stats,frontier,uncut = {},set(),set()
    for c in inv.LANE:
        roots = {a for a in members if new[a][0]==c}
        base = set(inv.walk(roots,edges,stops,'BAPVT'))-stops
        uncut.update(base)
        closed = stops|handoffs
        direct,pointers,all_edges = [set(inv.walk(roots,edges,closed,m))-closed
                                     for m in ('B','BAPV','BAPVT')]
        check(direct<=pointers<=all_edges<=base,c)
        frontier.update(all_edges)
        unresolved = [a for a in roots if not leads[a]['owner']]
        conflicts = [a for a in roots if leads[a]['owner'] and leads[a]['owner']!='component:'+c]
        stats[c] = dict(proposed=len(roots),counts=Counter(new[a][1] for a in roots),
            unknown_lead=len(unresolved),other_lead=len(conflicts),direct=len(direct),
            additional_pointers=len(pointers-direct),uncertain_tails=len(all_edges-pointers))
        print(c,len(roots),dict(sorted(stats[c]['counts'].items())),len(conflicts),len(unresolved))
    print('shapes',len(groups),'sites',sum(map(len,sites.values())))
    print('total',len(members),'changes',len(delta)-1,'frontier',len(frontier),'uncut',len(uncut))
    summary = dict(sha256=own.SHA,snapshot=REV,catalogue_sha256=digest,fdes=len(ends),
        excluded_partial=len(skipped),parent_sha256=sha((PARENT/'members.tsv').read_bytes()),
        components=stats,shapes=len(groups),call_sites=sites,proposed=len(members),frontier=len(frontier),without_handoffs=len(uncut),
        removed_from_frontier=sorted(map(hex,uncut-frontier)),boundary=boundary)
    save('delta.tsv', ('\n'.join(delta)+'\n').encode())
    save('summary.json',(json.dumps(summary,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    print(own.SHA, REV)
    run(*own.graph(2))
