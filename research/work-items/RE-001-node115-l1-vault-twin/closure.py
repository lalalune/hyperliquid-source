"""Extend the pinned tracker allocation with the second Vault decoder."""
import csv
import capstone
from collections import Counter
from twin import HERE, START, END, own, sha, check, json, save
import inventory as inv
from inventory_tracker import REV, rows


def run(im,ranges,graph):
    ends = dict(ranges)
    inv.BASE = REV
    reg,digest,skipped = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,_ = inv.graph(im,ends,graph)
    print(own.SHA,REV,digest,'excluded extents',len(skipped))
    previous = {}
    for path in ('envelope/members.tsv','votes/delta.tsv','vault-lockup/delta.tsv',
                 'subaccount-writers/delta.tsv','vault-json/delta.tsv','user-state/delta.tsv',
                 'tracker-bytes/delta.tsv'):
        for r in rows(path):
            a = int(r['start'],16)
            check(ends[a]==int(r['end'],16),hex(a))
            previous[a] = r['owner'],r['comparison']
    members = {a:v for a,v in previous.items() if v[0] in inv.LANE}
    check(len(members)==8555 and START not in members and START not in reg,'prior')
    rec, = json.loads((HERE/'comparison.json').read_text())['records']
    check(ends[START]==END and rec['start']==START and rec['end']==END and
          rec['relocation_qualified'] and sha(im.data[im.offset(START):im.offset(START)+END-START])
          ==rec['target_body_sha256'],'target')
    check(not slots[START] and inc[START]=={(0x1afa960,'B'),(0x27b6c90,'B')},inc[START])
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for c,k in sorted(inc[START]):
        buf = im.data[im.offset(c):im.offset(c)+ends[c]-c]
        hits = [(hex(pc),buf[pc-c:pc-c+n].hex()) for pc,n,m,s in md.disasm_lite(buf,c)
                if m=='call' and s==hex(START)]
        check(hits,hex(c))
        print('caller',hex(c),hex(ends[c]),hits,reg.get(c))
    direct = {v for v,k in edges[START] if k in ('A','B')}
    bound = {int(d['function'],16) for d in rec['destinations'].values() if 'function' in d}
    check(direct==bound,(direct-bound,bound-direct))
    members[START] = 'vaults','reloc'
    check(members[0x498ca00]==members[START],'peer')
    with (HERE/'helpers.tsv').open() as f:
        helpers = {int(r['target'],16):r['result'] for r in csv.DictReader(f,delimiter='\t')}
    check(helpers.keys()==direct,'closure')
    for v in sorted(direct):
        print('helper',hex(v),hex(ends[v]),helpers[v],members.get(v,reg.get(v)))
    typed = {int(r['start'],16) for r in rows('votes/vaults.tsv') if r['proposed']=='yes'}
    check({START,0x498ca00}<=typed,'typed twins')
    def counts(group):
        return sorted(Counter(members.get(a,reg.get(a,('-','open')))[1] for a in group).items())
    print('typed',len(typed),counts(typed),'overlap',len(typed&members.keys()))
    for c in inv.LANE:
        starts = {a for a,v in members.items() if v[0]==c}
        print(c,len(starts),counts(starts))
    print('total',len(members),counts(members))
    fields = [hex(START),hex(END),'vaults','reloc','1',inv.join(f'{x:x}:{k}' for x,k in inc[START]),
              inv.join(map(hex,slots[START])),inv.join(f'{k}:{p:x}' for k,p in loc[START]),
              inv.join(f'{p:x}:{t}' for p,t in names[START])]
    save('delta.tsv',('start\tend\towner\tcomparison\ttyped_vault\tcallers\tdata_slots\tlocations\tdecoder\n'
                      +'\t'.join(fields)+'\n').encode())


if __name__=='__main__':
    run(*own.graph(2))
