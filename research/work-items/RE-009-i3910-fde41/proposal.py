"""Print registry candidates, retaining each complete earlier registration. Never write a registry."""
import json
import sys

from redact import HOME,HERE,ROOTS,FOUR,LIST,FMT,FMT2,DROP,DEBUG,SHELL,ERROR,TRY,SMALL,NODE,sha,check

LABELS={FOUR:'Four optional File drops after a 12-byte prefix',
        LIST:'Checkpoint Vec Debug with eight-byte elements and an indirect text adapter',
        DROP:'Directory vector drop glue with shared ownership and zero-length landing',
        FMT:'Anyhow format_err with owned and borrowed message constructors',
        FMT2:'Anyhow format_err in the file-reader error paths',
        DEBUG:'Debug for a zero-sized formatting error',
        SHELL:'Anyhow object_downcast for shlex QuoteError',
        TRY:'Anyhow object_downcast for TryFromIntError',
        ERROR:'Anyhow object_downcast for core fmt Error'}
LABELS.update({pc:'String-layout '+('Debug' if k in (1,4,6) else 'Display')+' adapter'
               for k,pc in enumerate(SMALL)})
LIMITS={DROP:'The separate 78-byte Arc release differs from the 286-byte node release.',
        FMT:'The two immediate message helpers agree outside their fields. Their callees differ.'}
FILES=['comparison.json','controls.json','placed.bin','previous.json','compiler.json','prediction.json',
       'profile-objects.json','shared-objects.json','file-objects.json','records.json','alternatives.json']


def rows(part='all'):
    check(part in ('all','same','dissent'),"usage: proposal.py [all|same|dissent]")
    previous=json.loads((HERE/'previous.json').read_bytes())
    report=json.loads((HERE/'comparison.json').read_bytes())
    buf=(HERE/'placed.bin').read_bytes()
    check(report['target_sha256']==NODE and len(buf)==908 and
          [r['start']for r in previous]==list(ROOTS),"proposal scope")
    output=[]
    for old,r in zip(previous,report['records'],strict=True):
        pc=old['start']
        check((pc in LIMITS)==bool(r['dissent']),"reference split")
        if part!='all' and (part=='same')==bool(r['dissent']):
            continue
        n=old['end']-pc
        pos=r['source_offset']
        digest=sha(buf[pos:pos+n])
        for k in ('id','start','end','component','dependency','target_body_sha256'):
            check(old.get(k)==r.get(k),"previous identity")
        check(old['target']=='node115' and n==r['source_length'] and r['after']['raw_equal'] and
              not r['after']['relocation_bytes'] and
              old['target_body_sha256']==r['source_body_sha256']==digest,"prospective bytes")
        src=dict(path=str(HOME/'placed.bin'),encoding='binary',offset=pos,length=n,body_sha256=digest)
        note=LIMITS.get(pc,'The unchanged Storage classifier accepts every reference in this body.')
        entry=dict(old,prior_candidate=old,source=src,label=LABELS[pc]+f' ({pc:#x})',
                   source_kind='Rust 1.95.0 post-ThinLTO function with independently predicted PC-relative references',
                   evidence=str(HOME/'comparison.json'),
                   boundary_basis=f"Complete Linux #115 FDE and Rust symbol. All {len(r['fields'])} operands "
                                  f"placed before comparison. {note}")
        del entry['relocations']
        output.append(entry)
    check((len(output),sum(r['end']-r['start'] for r in output))==
          {'all':(17,908),'same':(15,610),'dissent':(2,298)}[part],"split cardinality")
    return dict(windows=output,data_windows=[],
                evidence_sha256={str(HOME/name):sha((HERE/name).read_bytes())for name in FILES})


if __name__=='__main__':
    json.dump(rows(*sys.argv[1:]),sys.stdout,indent=2)
    print()
