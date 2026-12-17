"""Update prior member lists by FDE address and trace the SubAccount callers."""
import csv
from collections import Counter
from writers import HERE, FALL, VEC, VH, FH, EXPECTED, own, inv, capstone, save, sha, check, json

REV = 'bc2c5939fd65519c7c9d004434d0c01b1e65ec95'
CALLER = 0x2248b10


def rows(path):
    with (HERE.parent/('RE-001-node115-l1-'+path)).open() as f:
        yield from csv.DictReader(f,delimiter='\t')


def run(im,ranges,graph):
    ends = dict(ranges)
    inv.BASE = REV
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,graph)
    print(own.SHA,REV,digest,'partial extents excluded',len(skipped))
    previous = {}
    for path in ['envelope/members.tsv','votes/delta.tsv','vault-lockup/delta.tsv']:
        for r in rows(path):
            a = int(r['start'],16)
            check(ends[a]==int(r['end'],16),r)
            previous[a] = r['owner'],r['comparison']
    previous = {a:v for a,v in previous.items() if v[0] in inv.LANE}
    check(len(previous)==8507,'old allocation')
    inv.BASE = '462f108ff5c1b5aade269560218921a642282678'
    old = inv.catalogue(im,ends)[0]
    new = dict(previous)
    for a in previous.keys() & (old.keys()-reg.keys()):
        new[a] = previous[a][0],'open'
    new.update({a:(c,k) for a,(c,k,_) in reg.items()})
    # Preserve the five non-lane boundaries from the lockup walk.
    env = json.loads((HERE.parent/'RE-001-node115-l1-envelope/comparison.json').read_text())
    for r,c in zip(env['records'][2:7],['vendored-crates']*3+['node-runtime']*2,strict=True):
        new.setdefault(r['start'],(c,'reloc'))
    doc = json.loads((HERE/'comparison.json').read_text())
    check(doc['sha256']==own.SHA,'binding')
    for r in doc['records']:
        a = r['start']
        off = im.offset(a)
        check(ends[a]==r['end'] and r['relocation_qualified'] and
              sha(im.data[off:off+ends[a]-a])==r['target_body_sha256'],hex(a))
        if a in (VEC,FALL):
            check(a not in new and inc[a]=={(CALLER,'B')} and not slots[a] and
                  {v for v,k in edges[a]}=={v for v in EXPECTED[a] if v in ends},hex(a))
            new[a] = 'vaults','reloc'
        else:
            check(reg[a][2],hex(a))
    check(inc[CALLER]=={(0x274c780,'B')} and ends[CALLER]==0x2249947,'caller')
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    off = im.offset(CALLER)
    buf = im.data[off:off+ends[CALLER]-CALLER]
    for a,n in [(VEC,5),(FALL,3)]:
        calls = [(hex(pc),buf[pc-CALLER:pc-CALLER+l].hex()) for pc,l,m,arg in md.disasm_lite(buf,CALLER)
                 if m=='call' and arg==hex(a)]
        check(len(calls)==n,hex(a))
        print(hex(a),calls)
    for a in [CALLER,0x274c780,VH,FH,*sorted((set(EXPECTED)-{VEC,FALL,VH,FH})|{0x25e8750,0x25e8bf0})]:
        print(hex(a),hex(ends[a]),new.get(a,'unallocated'),len(inc[a]),'callers',inv.join(map(hex,slots[a])))
    typed = {int(r['start'],16) for r in rows('votes/vaults.tsv') if r['proposed']=='yes'}
    group = {a for a in new if new[a][0] in inv.LANE}
    def counts(starts):
        return sorted(Counter(new.get(a,('-','open'))[1] for a in starts).items())
    print('typed',len(typed),counts(typed),'overlap',len(typed&group),sum(new[a][0]=='vaults' for a in typed&group))
    stops = set(new)|{0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,0x54ee070,0x54ee690}
    frontier = set()
    for c in inv.LANE:
        starts = {a for a in group if new[a][0]==c}
        other = set(inv.walk(starts,edges,stops,'BAPVT'))-stops
        frontier.update(other)
        print(c,len(starts),counts(starts),len(other))
    print('total',len(group),counts(group),'frontier',len(frontier))
    for filename,starts in [
        ('delta.tsv',{a for a in group|previous.keys() if previous.get(a)!=new[a]}),
        ('residual.tsv',{a for a in group|typed if new.get(a,('-','open'))[1] not in ('raw','reloc')})
    ]:
        table = ['start\tend\towner\tcomparison\ttyped_vault\tcallers\tdata_slots\tlocations\tdecoder']
        for a in sorted(starts):
            table.append('\t'.join([hex(a),hex(ends[a]),*new.get(a,('-','open')),str(int(a in typed)),
                inv.join(f'{x:x}:{k}' for x,k in inc[a]),inv.join(map(hex,slots[a])),
                inv.join(f'{k}:{p:x}' for k,p in loc[a]),inv.join(f'{p:x}:{t}' for p,t in names[a])]))
        print(filename,len(table)-1)
        save(filename, ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    run(*own.graph(2))
