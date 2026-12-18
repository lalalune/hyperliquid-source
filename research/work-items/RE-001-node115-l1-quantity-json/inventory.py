"""Replay incoming and outgoing edges and apply this delta to the order writer snapshot."""
import csv
import json
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-l1-tracker-drop')
sys.path.insert(0,str(BASE))
from inventory_drop import inv, own, sha, check


def main():
    im,fdes,rows=own.graph(2)
    ends=dict(fdes)
    doc=json.loads((HERE/'windows.json').read_bytes())
    check(sha(im.data)==doc['target']['sha256']==own.SHA,'node')
    prior={}
    for p in [BASE/'members.tsv', BASE.parent/'RE-001-node115-l1-cancel-routes/delta.tsv',
              BASE.parent/'RE-001-node115-l1-order-writers/updates.tsv',
              BASE.parent/'RE-001-node115-l1-order-writers/delta.tsv']:
        with p.open() as stream:
            for r in csv.DictReader(stream,delimiter='\t'):
                a=int(r['start'],16)
                check(int(r['end'],16)==ends[a],'extent')
                if r['owner'] in inv.LANE:
                    prior[a]=(r['owner'],r['comparison'])
    check(len(prior)==9046,'snapshot')
    edges,inc,loc,names,slots,_=inv.graph(im,ends,rows)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    report=['owner\tstart\tend\tcomparison\tparent_sites\tsequence\tvtbl\tfmt\terror\tcallees']
    print(own.SHA,len(fdes))
    for r in sorted(doc['records'],key=lambda x:x['start']):
        a=r['start']
        check(a not in prior and r['end']==ends[a],'overlap')
        check(not loc[a] and not slots[a] and inc[a] and all(k=='B' for p,k in inc[a]),'inbound')
        seq,fmt,err=[r[key]['start'] for key in ('visitor','formatter','error')]
        check({seq,err} <= {b for b,k in edges[a] if k=='B'},'decoder edges')
        parents=[]
        for p,k in sorted(inc[a]):
            offset=im.offset(p)
            sites=[hex(i.address) for i in md.disasm(im.data[offset:offset+ends[p]-p],p)
                   if i.mnemonic in ('call','jmp') and i.op_str==hex(a)]
            check(sites,(hex(a),hex(p)))
            parents.append(hex(p)+':'+','.join(sites))
        print(hex(a),len(parents),sum(len(x.split(',')) for x in parents),hex(seq),hex(fmt),hex(err))
        report.append('\t'.join(['assets',hex(a),hex(ends[a]),'reloc','|'.join(parents),
                     hex(seq),hex(r['table']),hex(fmt),hex(err),
                     '|'.join(f'{b:#x}:{k}' for b,k in sorted(edges[a]))]))
        prior[a]=('assets','reloc')
    check(len(prior)==9059 and all(ends[a]<=b for a,b in zip(sorted(prior),sorted(prior)[1:])), 'distinct')
    for scope in ['assets','union']:
        kinds=[k for c,k in prior.values() if scope=='union' or c==scope]
        print(scope,len(kinds),len(kinds)-kinds.count('open'),[(k,kinds.count(k)) for k in sorted(set(kinds))])
    output=('\n'.join(report)+'\n').encode()
    if '--write' in sys.argv:
        (HERE/'delta.tsv').write_bytes(output)
    check((HERE/'delta.tsv').read_bytes()==output,'delta')
    print(sha(output))


if __name__=='__main__':
    main()
