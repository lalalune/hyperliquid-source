"""Replay the eight allocations and the typed vault subset across the two reader results."""
import csv
from collections import Counter
from lockup import HERE, START, END, own, sha, check, json, save, capstone
import inventory as inv

REV = '462f108ff5c1b5aade269560218921a642282678'
PREVIOUS = 'b7fb7a07e17100fcde8a42fc8f0ef85c947f6a77'
PARENT = HERE.parent/'RE-001-node115-l1-votes'


def rows(path):
    with path.open() as f:
        yield from csv.DictReader(f,delimiter='\t')


def run(im,ranges,graph):
    ends = dict(ranges)
    inv.BASE = PREVIOUS
    prev = inv.catalogue(im,ends)[0]
    inv.BASE = REV
    current,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,graph)
    prior = {}
    for path in (HERE.parent/'RE-001-node115-l1-envelope/members.tsv',PARENT/'delta.tsv'):
        for r in rows(path):
            a = int(r['start'],16)
            check(ends[a]==int(r['end'],16),a)
            prior[a] = r['owner'],r['comparison']
    check(len(prior)==8443,'parent')
    new = dict(prior)
    for a in prior.keys() & (prev.keys()-current.keys()):
        new[a] = prior[a][0],'open'
    new.update({a:(c,k) for a,(c,k,_) in current.items()})
    for p,a in [(HERE,START),(HERE.parent/'RE-001-node115-l1-vault-reader',0x4d62e90)]:
        doc = json.loads((p/'comparison.json').read_text())
        r, = doc['records']
        check(a not in current and r['start']==a and r['end']==ends[a] and doc['sha256']==own.SHA
              and r['relocation_qualified'] and sha(im.data[im.offset(a):im.offset(a)+ends[a]-a])
              ==r['target_body_sha256'],hex(a))
        new[a] = 'vaults','reloc'
    # Keep the packet-only dependency and runtime boundaries used by the parent walk.
    env = json.loads((HERE.parent/'RE-001-node115-l1-envelope/comparison.json').read_text())
    for r,c in zip(env['records'][2:7],['vendored-crates']*3+['node-runtime']*2,strict=True):
        new.setdefault(r['start'],(c,'reloc'))
    check(inc[START]=={(0x4899630,'B'),(0x5990870,'B')} and not slots[START],'entry')
    check(inc[0x4add620]=={(START,'B')} and inc[0x4d62e90]=={(0x4add620,'B')},'reader chain')
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    callers = []
    for caller,_ in sorted(inc[START]):
        raw = im.data[im.offset(caller):im.offset(caller)+ends[caller]-caller]
        hits = [(hex(pc),raw[pc-caller:pc-caller+n].hex()) for pc,n,op,arg in md.disasm_lite(raw,caller)
                if op in ('call','jmp') and arg==hex(START)]
        check(hits,hex(caller))
        callers.append([hex(caller),hex(ends[caller]),hits])
    print(own.SHA,REV,digest,len(skipped))
    print('callers',callers)
    members = {a for a,(c,_) in new.items() if c in inv.LANE}
    delta = ['start\tend\tprior\tprior_comparison\towner\tcomparison\txref\tdata_slots\tlocations\tdecoder']
    for a in sorted(members|prior.keys()):
        if prior.get(a)==new[a]:
            continue
        refs = sorted(f'{d}{x:x}:{k}' for d,g in [('from',inc),('to',edges)] for x,k in g[a] if x!=a)
        delta.append('\t'.join([hex(a),hex(ends[a]),*prior.get(a,('-','-')),*new[a],
             refs[0] if refs else '-',inv.join(map(hex,slots[a])),inv.join(f'{k}:{p:x}' for k,p in loc[a]),
             inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    save('delta.tsv', ('\n'.join(delta)+'\n').encode())
    typed = {int(r['start'],16) for r in rows(PARENT/'vaults.tsv') if r['proposed']=='yes'}
    def counts(group):
        return sorted(Counter(new.get(a,('-','open'))[1] for a in group).items())
    print('typed',len(typed),counts(typed),'shared with any allocation',len(typed&members),
          'shared with vaults',sum(new.get(a,('-',))[0]=='vaults' for a in typed))
    stops = set(new)|{0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,0x54ee070,0x54ee690}
    frontier = set()
    for c in inv.LANE:
        group = {a for a in members if new[a][0]==c}
        other = set(inv.walk(group,edges,stops,'BAPVT'))-stops
        frontier.update(other)
        print(c,len(group),counts(group),len(other))
    print('total',len(members),counts(members),'frontier',len(frontier),'delta',len(delta)-1)
    boundary = {x for x,_ in inc[START]|edges[START]|outside[START]}|{START,0x4d62e90}
    detail = ['start\tend\towner\tstatus\treader_edge\tcallers\tdata_slots']
    for a in sorted(boundary):
        links = inv.join(f'{d}:{k}' for d,g in [('from',inc),('to',edges),('outside',outside)]
                         for x,k in g[START] if x==a)
        detail.append('\t'.join([hex(a),hex(ends[a]) if a in ends else '-',*new.get(a,('-','open')),
                                 links,str(len(inc[a])),inv.join(map(hex,slots[a]))]))
    save('edges.tsv', ('\n'.join(detail)+'\n').encode())


if __name__=='__main__':
    run(*own.graph(2))
