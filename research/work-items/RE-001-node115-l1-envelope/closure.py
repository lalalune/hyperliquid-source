"""RE-001 #3929. Follow the signed-action sequence and reconcile eight L1 allocations."""
from collections import Counter
import csv
import json
import capstone
from verify import (HERE, own, sha, check, save, SEQ_REF, SEQ_VEC, BORROW, OWN, EXPIRY,
                    BATCH_REF, BATCH_VEC)
import inventory as inv

PARENT = HERE.parent/'RE-001-node115-l1-margin-closure'
REV = '6190e92a5d678a5e106554e0d31f6503214fd4a0'
PAIR, FIELD = 0x531d660, 0x59d83a0
CHAIN = {BATCH_REF:{PAIR}, BATCH_VEC:{PAIR}, SEQ_REF:{BATCH_REF}, SEQ_VEC:{BATCH_VEC},
         BORROW:{SEQ_REF}, OWN:{SEQ_REF,SEQ_VEC}, FIELD:{BORROW}, EXPIRY:{OWN}}


def run(im, ranges, rows):
    ends = dict(ranges)
    inv.BASE = REV
    reg, digest, skipped = inv.catalogue(im, ends)
    edges, incoming, loc, names, slots, outside = inv.graph(im, ends, rows)
    owner, status, basis = {}, {}, {}
    with (PARENT/'members.tsv').open() as stream:
        for r in csv.DictReader(stream,delimiter='\t'):
            a = int(r['start'],16)
            check(a not in owner and ends[a]==int(r['end'],16),r)
            owner[a],status[a],basis[a] = r['owner'],r['packet'] if r['packet']!='-' else 'open','parent'
    check(len(owner)==7569, 'parent')
    prior = dict(owner)
    for a,(c,label,dep) in reg.items():
        owner[a],status[a],basis[a] = c,label,'catalogue'
    for folder,allocations in [
            (PARENT,['risk']*2+['rust-alloc']*2),
            (HERE,['action-wire']*2+['vendored-crates']*3+['node-runtime']*2)]:
        doc = json.loads((folder/'comparison.json').read_bytes())
        check(doc['sha256']==own.SHA,'node')
        for r,c in zip(doc['records'][:len(allocations)],allocations,strict=True):
            a = r['start']
            check(a not in reg and ends[a]==r['end'] and r['relocation_qualified'] and
                  im.data[im.offset(a):im.offset(a)+ends[a]-a].hex()==r['target_hex'],hex(a))
            owner[a],status[a],basis[a] = c,'raw' if r['raw_equal'] else 'reloc',folder.name
    chain = []
    for a,callers in CHAIN.items():
        check(incoming[a]=={(b,'B') for b in callers} and not slots[a],hex(a))
        chain.append(dict(start=hex(a),end=hex(ends[a]),owner=owner[a],status=status[a],
                          incoming=sorted(map(hex,callers)),
                          outgoing=sorted([hex(b),k] for b,k in edges[a]),
                          non_fde=sorted([hex(b),k] for b,k in outside[a])))
    check(owner[FIELD]=='abci','competing allocation')
    stops = set(owner) | {0x451b950, 0x3d526f0, 0x46dd7b0}
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    members = ['owner\tstart\tend\tprior\tbasis\tcomparison\tshape\txref\tdata_slots\tlocations\tdecoder']
    stats, shapes, frontier, all_members = {}, {}, set(), set()
    for c in inv.LANE:
        roots = {a for a,v in owner.items() if v==c}
        check(not roots & all_members,c)
        all_members.update(roots)
        direct,pointers,all_edges = [set(inv.walk(roots,edges,stops,m))-stops
                                     for m in ('B','BAPV','BAPVT')]
        check(direct<=pointers<=all_edges,c)
        frontier.update(all_edges)
        counts = Counter()
        for a in sorted(roots):
            data = im.data[im.offset(a):im.offset(a)+ends[a]-a]
            norm,complete = inv.classes.normalize(md,data,a)
            check(complete,hex(a))
            group = shapes.setdefault(sha(norm),a)
            counts[status[a]] += 1
            links = sorted((owner.get(b)!=c,k[0]=='T',f'{tag}{b:x}:{k}') for tag,g in
                           [('from',incoming),('to',edges)] for b,k in g[a] if b!=a)
            members.append('\t'.join([c,hex(a),hex(ends[a]),prior.get(a,'-'),basis[a],status[a],
                hex(group),links[0][2] if links else '-',inv.join(map(hex,slots[a])),
                inv.join(f'{k}:{p:x}' for k,p in loc[a]), inv.join(f'{p:x}:{t}' for p,t in names[a])]))
        stats[c] = dict(proposed=len(roots),counts=counts,direct=len(direct),
                        additional_pointers=len(pointers-direct),uncertain_tails=len(all_edges-pointers))
    summary = dict(sha256=own.SHA,snapshot=REV,catalogue_sha256=digest,fdes=len(ends),
                   excluded_partial=len(skipped),chain=chain,components=stats,shapes=len(shapes),
                   proposed=len(all_members),frontier=len(frontier),
                   removed={hex(a):owner[a] for a in sorted(set(prior)-all_members)})
    save('members.tsv', ('\n'.join(members)+'\n').encode())
    save('summary.json',(json.dumps(summary,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    print(own.SHA, REV)
    run(*own.graph(2))
