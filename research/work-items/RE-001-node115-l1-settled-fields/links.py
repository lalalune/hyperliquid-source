"""Reconcile L1 FDE ownership against the newly integrated catalogue and five paired builds."""
from collections import Counter
import csv
import capstone
from specs import HERE, ROOT, CASES, TOKEN, ORACLE, TABLES, own, sha, check, save, json
import inventory as inv

REV = 'f9c2f9dc7acbb781043a0f96b6fa345832d2c1f2'


def verify(im, fdes, rows):
    check(sha(im.data)==own.SHA, 'node')
    ends = dict(fdes)
    inv.BASE = REV
    reg, digest, skipped = inv.catalogue(im, ends)
    edges, inc, loc, names, slots, outside = inv.graph(im, ends, rows)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    print(own.SHA, REV, digest, 'FDEs', len(ends), 'excluded', len(skipped))
    prior = ROOT/'research/work-items/RE-001-node115-l1-history-asset/members.tsv'
    check(sha(prior.read_bytes())=='f57bf1ba5dabcb8052e020d761a85985269ff36df6b92d91cb3cb1ead82b9a50','members')
    old = {}
    with prior.open() as stream:
        for r in csv.DictReader(stream, delimiter='\t'):
            a = int(r['start'],16)
            check(a not in old and ends[a]==int(r['end'],16),hex(a))
            old[a] = r['owner'],r['comparison']
    check(not old.keys() & CASES.keys() and len(old)==8714, 'duplicate')
    current = {a:(c,k) for a,(c,k,_) in reg.items()}
    for a,(c,k) in old.items():
        # Keep prior ownership hypotheses but reopen withdrawn comparisons.
        current.setdefault(a,(c,k if k in ('extent','different') else 'open'))
    for a,(ty,n,c) in CASES.items():
        component = 'assets' if a in (TOKEN,ORACLE) else 'exchange'
        doc = json.loads((HERE/ty/'comparison.json').read_bytes())
        r, = doc['records']
        check(a not in current and reg[c][0]==component and not reg[c][2] and
              inc[a]=={(c,'B')} and not slots[a] and names[a]==names[c] and
              {t for _,t in names[a]}=={f'struct {ty} with {n} elements'},ty)
        check(doc['sha256']==own.SHA, ty)
        for addr,record in [(a,r),(c,doc['caller'])]:
            i = im.offset(addr)
            check(record['start']==addr and record['end']==ends[addr] and record['relocation_qualified']
                  and sha(im.data[i:i+ends[addr]-addr])==record['target_body_sha256'],ty)
        buf = bytes.fromhex(doc['caller']['target_hex'])
        (pc, code), = [(pc,buf[pc-c:pc-c+l].hex()) for pc,l,m,x in md.disasm_lite(buf,c)
                    if m=='call' and x==hex(a)]
        check(pc+1-c == doc['caller']['visitor_operand'],ty)
        print(ty,hex(c),hex(ends[c]),hex(pc),code,hex(a),hex(ends[a]))
        fns = {int(d['function'],16) for d in r['destinations'].values() if 'function' in d}
        check({b for b,k in edges[a] if k in ('B','A')}==fns,ty)
        for b,k in sorted(edges[a]):
            print(k,hex(b),hex(ends[b]),reg.get(b))
        for v in TABLES:
            if hex(v) in r['destinations']:
                b = TABLES[v][0]
                check((b,f'V{v:x}+18') in edges[a] and reg[b][0]==('risk' if a==ORACLE else component),ty)
        print('outside',sorted((hex(v),k) for v,k in outside[a]))
        current[a] = component,'reloc'
    roots = {a for a,(c,k) in current.items() if c in inv.LANE}
    stops = set(current) | {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
                            0x54ee070,0x54ee690,0x53cad70,0x53cb060}
    frontier = set()
    for c in inv.LANE:
        starts = {a for a in roots if current[a][0]==c}
        walks = [set(inv.walk(starts,edges,stops,m))-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0] <= walks[1] <= walks[2], c)
        frontier.update(walks[2])
        print(c,len(starts),sorted(Counter(current[a][1] for a in starts).items()),
              'reachable',*map(len,walks))
    print('all',len(roots),sorted(Counter(current[a][1] for a in roots).items()),len(frontier))
    print('added',len(roots-old.keys()),'removed',len(old.keys()-roots))
    table = ['owner\tstart\tend\tcomparison\tbasis\txref\tdata_slots\tlocations\tdecoder']
    for a in sorted(roots):
        origin = 'packet' if a in CASES else 'catalogue' if a in reg else 'prior'
        links = sorted((current.get(b,('-',))[0]!=current[a][0], k[0]=='T', f'{d}{b:x}:{k}')
                       for d,g in [('from',inc),('to',edges)] for b,k in g[a] if a!=b)
        table.append('\t'.join([current[a][0],hex(a),hex(ends[a]),current[a][1],origin,
            links[0][2] if links else '-',inv.join(map(hex,slots[a])),
            inv.join(f'{k}:{p:x}' for k,p in loc[a]),inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    save('members.tsv', ('\n'.join(table)+'\n').encode())


if __name__=='__main__':
    verify(*own.graph(2))
