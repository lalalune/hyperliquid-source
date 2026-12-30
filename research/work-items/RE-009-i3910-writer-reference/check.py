"""Recreate seven review records with the unchanged storage classifier."""
import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode=True
from blind import HERE, ROOT, baseline, spans, blind, projections, digest, refs, verify, require
from resolve import DEBUG, HEIGHT, PLACE, FORWARD, GROUP, LOOKUP, witnesses


CHOSEN={'local-32':{HEIGHT,PLACE,FORWARD},'lookup-12':{LOOKUP},'stream':DEBUG|{GROUP}}
CONTROLS={'local-24':{HEIGHT,PLACE,FORWARD},'forward-unified':{HEIGHT,PLACE,FORWARD},
          'lk':{LOOKUP},'current':{GROUP},'pending':{GROUP}}
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SAME=set(refs.SAME)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path,doc):
    path.write_text(json.dumps(doc,indent=2)+'\n', encoding="utf-8")


def regenerate(base,target,controls):
    """A program contributes whole rows. The separately compiled alternatives stay separate."""
    library=refs.placer.library()
    plans={}
    for byte in (0xcc,0):
        node=blind(target.elf,byte)
        for name,starts in CHOSEN.items():
            folder=base/name/'objects'
            values=[dict(r,harness='writer-reference-'+name) for r in projections(folder,node,library)
                    if int(r['start'],16) in starts]
            require(len(values)==len(starts),'one compiler source per selected function')
            for r in values:
                a=int(r['start'],16)
                if byte==0xcc:
                    plans[a]=r
                else:
                    require(plans[a]==r,'candidate set changed with operand fill')
        del node
    out=[]
    misses={}
    for name,starts in (CHOSEN| (CONTROLS if controls else {})).items():
        folder=base/name/'objects'
        require(folder.exists(),f'missing build {name}')
        # Compare from the actual objects, including the nested-call filters of deep.py.
        rows=refs.windows(folder,target,starts,library)
        for r in rows:
            r.pop('body')
            r['harness']='writer-reference-'+name
            verify.check(target,r)
        if name in CHOSEN:
            require(len(rows)==len(starts),'selected function lost')
            out.extend(rows)
        else:
            misses[name]=dict(omitted=[hex(a) for a in sorted(starts-{int(r['start'],16) for r in rows})],
                              comparisons=[describe(r) for r in rows])
    return sorted(out,key=lambda r:int(r['start'],16)),[plans[a] for a in sorted(plans)],misses


def describe(record):
    return dict(start=record['start'],equal=sum(f['class'] in SAME for f in record['fields']),
                rejected=[dict(offset=hex(f['offset']),reason=f['class'],compiler=f['compiled'].get('size'))
                          for f in record['fields'] if f['class'] not in SAME],
                digest=digest(json.dumps(record,sort_keys=True).encode()))


def audit(target,records,plans):
    require([int(r['start'],16) for r in records]==sorted(spans),'exactly seven ordered FDEs')
    origin={r['start']:r for r in baseline}
    node=blind(target.elf)
    refine=witnesses(node)
    total=Counter()
    results=[]
    for r,plan in zip(records,plans,strict=True):
        a=int(r['start'],16)
        size,offsets=spans[a]
        require(r['start']==plan['start'] and r['symbol']==plan['symbol'] and r['harness']==plan['harness'],'source identity')
        require([f['offset'] for f in r['fields']]==offsets,'baseline field membership')
        raw=bytes.fromhex(plan['compiler'])
        require(len(raw)==size and all(raw[o:o+4]==bytes(4) for o in offsets),'nonzero compiler field')
        require(digest(refs.raw_equal.closure.masked(raw,[(o,4) for o in offsets]))==r['sha256'],'compiler digest')
        placement=bytearray(raw)
        outcomes=[]
        for f,c in zip(r['fields'],plan['fields'],strict=True):
            off=f['offset']
            require((off,f['kind'])==(c['offset'],c['kind']),'compiler RELA')
            # Pass the compiler projection only. The resolver receives no measured operands.
            rule,allowed=refine(a,dict(offset=off,compiled=f['compiled']),[int(s,16) for s in c['candidates']])
            if len(allowed)==1:
                placement[off:off+4]=struct.pack('<i',allowed[0]-4-a-off)
            outcomes.append(dict(offset=hex(off),rule=rule,allowed=[hex(s) for s in allowed]))
        # Unblind after computing the choices and the incomplete byte string.
        verify.check(target,r)
        code=target.elf.body(a,size)
        require(refs.uc.same_code(raw,[(o,4) for o in offsets],code),'compiler opcode or non-RELA byte')
        report=Counter()
        regressions=[]
        gains=[]
        for f,g,p in zip(r['fields'],origin[r['start']]['fields'],outcomes,strict=True):
            off=f['offset']
            pc=a+off
            actual=hex(pc+4+target.node.displacement(pc))
            allowed=p['allowed']
            status='unique' if allowed==[actual] else 'ambiguous' if actual in allowed else 'miss'
            p.update(actual=actual,result=status)
            report[status]+=1
            if f['class'] in SAME and g['class'] not in SAME:
                gains.append(hex(off))
            if f['class'] not in SAME and g['class'] in SAME:
                regressions.append(hex(off))
        total.update(report)
        if a==LOOKUP:
            require(placement==code,'lookup must agree before revealing its operands')
        raw_equal=sum(x==y for x,y in zip(raw,code,strict=True))
        placed_equal=sum(x==y for x,y in zip(placement,code,strict=True))
        result=dict(start=hex(a),size=size,summary=dict(report),raw_equal=raw_equal,proposal_equal=placed_equal,
                    target_sha256=digest(code),proposal_sha256=digest(placement),gains=gains,regressions=regressions,
                    fields=outcomes)
        results.append(result)
        print(hex(a),size,dict(report),'raw',raw_equal,'predicted',placed_equal,'gained',len(gains),'lost',len(regressions))
    return dict(target=TARGET,total=dict(total),rows=results)


def falsify(target,records):
    def reject(label,start,offset,mutate):
        r=copy.deepcopy(next(r for r in records if int(r['start'],16)==start))
        f=next(f for f in r['fields'] if f['offset']==offset)
        mutate(r,f)
        try:
            verify.check(target,r)
        except (ValueError,AssertionError,SystemExit):
            print('rejected',label)
            return
        raise AssertionError(label)
    reject('wrong length',LOOKUP,0x32,lambda r,f:r.update(bytes=r['bytes']-1))
    reject('wrong helper',LOOKUP,0x32,lambda r,f:f['compiled'].update(sha256='0'*64))
    reject('repeated integer omitted',LOOKUP,0xda,lambda r,f:r['fields'].remove(f))
    reject('renamed field',LOOKUP,0x7c,lambda r,f:f['compiled'].update(data=b'blocknumber'.hex()))
    reject('rerouted store',FORWARD,0xaa,lambda r,f:f.update(to=hex(PLACE)))
    reject('swapped tree release',GROUP,0x118,lambda r,f:f.update(to=next(g['to'] for g in r['fields'] if g['offset']==0x127)))
    reject('unearned route',GROUP,0x27,lambda r,f:f.update({'class':'code'}))
    reject('wrong reference delta',HEIGHT,0x369,lambda r,f:f.update(delta=f['delta']+1))


def main():
    args=argparse.ArgumentParser()
    args.add_argument('--build',type=Path,help='recreate review records from compiled objects')
    args.add_argument('--controls',action='store_true')
    args.add_argument('--emit',type=Path,help='write a fresh packet in a scratch directory')
    opts=args.parse_args()
    target=refs.Target()
    require(digest(target.elf.data)==TARGET,'wrong target')
    if opts.build:
        records,plans,misses=regenerate(opts.build,target,opts.controls)
        if not opts.emit:
            require(records==read(HERE/'records.json') and plans==read(HERE/'compiler.json'),'object replay changed')
            if opts.controls:
                require(misses==read(HERE/'controls.json'),'control replay changed')
    else:
        require(not opts.emit and not opts.controls,'generation needs --build')
        records=read(HERE/'records.json')
        plans=read(HERE/'compiler.json')
    for r in baseline:
        verify.check(target,r)
    print('baseline',verify.summary(baseline))
    report=audit(target,records,plans)
    print('selected',verify.summary(records))
    print('blind comparison',report['total'])
    falsify(target,records)
    if opts.emit:
        opts.emit.mkdir(exist_ok=False)
        write(opts.emit/'records.json',records)
        write(opts.emit/'compiler.json',plans)
        write(opts.emit/'comparison.json',report)
        if opts.controls:
            write(opts.emit/'controls.json',misses)
    else:
        require(report==read(HERE/'comparison.json'),'comparison changed')


if __name__=='__main__':
    main()
