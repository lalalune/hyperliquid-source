"""Compare direct child calls of the 23 recovered references. Diagnostic only."""
from collections import Counter
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
from blind import HERE, baseline, refs, require, digest, blind

def collect(base,records,target):
    node=blind(target.elf)
    library=refs.placer.library()
    prior={r['start']:r for r in baseline}
    raw=[]
    for source in sorted({r['harness'] for r in records}):
        d=base/source.removeprefix('writer-reference-')/'objects'
        files=sorted(p for p in d.glob('*.o') if 'no-opt' not in p.name)
        build=refs.placer.Build([f.read_bytes() for f in files],library)
        engine=refs.deep.Placer(node,build)
        for r in records:
            if r['harness']!=source:
                continue
            found=[]
            for obj in build.objects:
                for names,sec,offset,n in obj.functions():
                    if r['bytes']!=n or r['symbol']!=refs.plain(sorted(names)[0]):
                        continue
                    blob,fields=obj.body(sec,offset,n)
                    if digest(refs.raw_equal.closure.masked(blob,fields))==r['sha256']:
                        found.append((obj,sec,offset))
            (obj,sec,offset),=found
            for f,g in zip(r['fields'],prior[r['start']]['fields'],strict=True):
                if f['class']!='code' or g['class'] in refs.SAME:
                    continue
                kind,i,add=obj.relocations(sec)[offset+f['offset']]
                entry=engine.entry(obj,i,add)
                require(entry is not None,'missing first child')
                _,owner,part,start,length,_=entry
                require(length==f['compiled']['size'],'first callee form')
                text=owner.section(part)
                nested=[]
                for at,(k,idx,delta) in sorted(owner.relocations(part).items()):
                    if not start<at<start+length or k not in (2,4) or text[at-1] not in (0xe8,0xe9):
                        continue
                    sub=engine.entry(owner,idx,delta)
                    if not sub:
                        name,owner2,*_=engine.symbol(owner,idx)
                        require(owner2 is None and name and delta==-4,"expected external declaration")
                        nested.append(dict(offset=at-start,undefined=name))
                        continue
                    _,leaf,s,b,n,_=sub
                    body,mask=leaf.body(s,b,n)
                    nested.append(dict(offset=at-start,size=n,fields=[o for o,w in mask],
                                       sha256=digest(refs.raw_equal.closure.masked(body,mask))))
                raw.append(dict(caller=r['start'],offset=f['offset'],calls=nested))
    return raw


def check(target,records,entries):
    old={r['start']:r for r in baseline}
    changed={(r['start'],f['offset']):f for r in records for f,g in zip(r['fields'],old[r['start']]['fields'],strict=True)
             if f['class']=='code' and g['class'] not in refs.SAME}
    require(len(changed)==len(entries),'gain count')
    counts=Counter()
    for row in entries:
        f=changed.pop((row['caller'],row['offset']))
        a=int(f['to'],16)
        tally=Counter()
        for call in row['calls']:
            off=call['offset']
            require(off in f['compiled']['fields'] and target.read(a+off-1,1) in (b'\xe8',b'\xe9'),'child edge')
            b=a+off+4+target.node.displacement(a+off)
            n=target.elf.fdes[b]['end']-b if b in target.elf.fdes else None
            if 'undefined' in call:
                require(target.plt.get(b)==call['undefined'],'external callee')
                status='symbol'
            elif n!=call['size']:
                status='extent'
            else:
                masked=refs.raw_equal.closure.masked(target.read(b,n),[(o,4) for o in call['fields']])
                status='equal' if digest(masked)==call['sha256'] else 'body'
            tally[status]+=1
            observed=dict(target=hex(b),n=n,status=status)
            if 'observed' in call:
                require(observed==call['observed'],'nested comparison changed')
            else:
                call['observed']=observed
        print(row['caller'],hex(row['offset']),hex(a),dict(tally))
        counts.update(tally)
    print('direct E8/E9 across gained references, counting repeated uses',dict(counts))


if __name__=='__main__':
    raw=HERE/'children.json'
    records=json.loads((HERE/'records.json').read_text())
    target=refs.Target()
    entries=collect(Path(sys.argv[1]),records,target) if len(sys.argv)>1 else json.loads(raw.read_text())
    check(target,records,entries)
    if len(sys.argv)==3:
        Path(sys.argv[2]).write_text(json.dumps(entries,indent=2)+'\n')
    else:
        require(entries==json.loads(raw.read_text()),'nested record changed')
