"""Freeze every field before opening the old masks and the thirteen complete target functions."""
from functools import cache
from pathlib import Path
from struct import pack_into
import sys

sys.path[:0]=['tools','research/work-items/RE-009-i3910-storage-reference-check']
import byte_progress as bp
import verify
import refs

from redact import (inputs,canon,check,sha,json,HERE,TARGET,NODE,ROOTS,CLONE,SER,DROP,STAGE,cs,operands,i32)
from predict import predict,masked,W
from confirm import capture_data,reject

FROZEN='5c3db101b5f096c7ff55fb29bea899f3bb6c8d19d716734cb0eb800062114bbc'
BASE='1bdddf242ac2536315b5dd94124278076208a1f1'


def blinded():
    expected=(HERE/'prediction.json').read_bytes()
    check(sha(expected)==FROZEN,'precomparison digest')
    for fill in (0x55,0xcc):
        check(predict(fill)==expected,'different prediction under '+hex(fill))
    print('PASS identical blinded prediction',FROZEN)
    return json.loads(expected)


@cache
def file(path):
    return Path(path).read_bytes()


@cache
def load(path):
    return bp.loads_evidence(file(path))


def original(r,obj):
    s=r['source']
    length=r['end']-r['start']
    check(s['encoding']=='binary' and s.get('length',length)==length,'old object')
    raw=file(s['path'])[s['offset']:s['offset']+length]
    check(len(raw)==length and sha(raw)==s['body_sha256'],'historical body')
    ref=r['relocations']
    old=load(ref['path'])
    for k in ref['pointer']:
        old=old[k]
    fields=[[f['offset'],f.get('kind',f.get('type')),f['addend']]for f in old]
    check(fields==obj['fields'] and masked(raw,[f[0]for f in fields])==obj['raw'],'prior field geometry')
    return raw,old


def compiler_sources(t):
    # These historic files can include target operands. Inspect only after the prediction check.
    j=load(W/'RE-009-i3910-journal-more/helpers.json')
    r,=[r for r in j if r['start']==hex(SER)]
    verify.check(t,r)
    check(all(f['class'] in refs.SAME for f in r['fields']),'serializer reference check')
    h=load(HERE/'hints.json')
    check(h['serializer']==[f['compiled']for f in r['fields'][:2]],'two prelink fingerprints')
    for key,path,k in [('rayon','RE-009-abci-zip-bridge/census.json','relocations'),
                       ('expand','RE-009-i3923-abci-dec24-lthash-tables/records.json','object_relocations')]:
        names={str(m['offset']):m['symbol']for m in load(W/path)['records'][0][k]}
        check(h[key]==names,key+' source names')
    return r


def evaluate(pk):
    t=refs.Target()
    check(sha(t.elf.data)==NODE==pk['node'],'node #115')
    objects=inputs()
    old=load(HERE/'previous.json')
    check([row['start']for row in old]==list(ROOTS),'prior ordering')
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    typed=compiler_sources(t)
    data,extra,compiled=capture_data(t,pk,objects)
    rows=[]
    payload=bytearray()
    tests={}
    for r in old:
        pc=r['start']
        plan=pk['plan'][hex(pc)]
        obj=objects[pc]
        code=bytes.fromhex(plan['code'])
        source,fields=original(r,obj)
        n=len(code)
        check(r['end']==t.elf.fdes[pc]['end']==pc+n and r['target']=='node115','full extent')
        frame=t.elf.frame(pc)
        observed=t.read(pc,n)
        check(sha(code)==plan['sha256']==sha(observed)==r['target_body_sha256'],'body '+hex(pc))
        oldcmp=bp.compare(source,observed,fields)
        newcmp=bp.compare(code,observed,[])
        check(oldcmp['relocation_qualified'] and not oldcmp['raw_equal'] and newcmp['raw_equal'],'raw equality')
        instructions=operands(md,code,pc)
        ds=[]
        mutated=[]
        alternate=[]
        historic=[]
        for original_field,new in zip(fields,plan['fields'],strict=True):
            k=new['offset']
            check(k==original_field['offset'] and i32(code,k)==new['word'] and
                  pc+k+4+new['tail']+new['word']==new['destination'],'field equation')
            if not (pc==DROP and k in (97,209)):
                check(instructions[k]==new['destination'],'disassembly')
            a,label=t.destination(pc,k,new['kind'],-new['tail'])
            to=label or hex(a)
            check((new.get('callee') or new['destination'])==(label or a) or
                  (label and t.section(new['destination'])=='.plt'),'resolved destination')
            if pc==SER:
                check(any(x['offset']==k and x['to']==to for x in typed['fields']),'typed serializer')
            dst=new['destination']
            why='direct placement'
            if a in t.elf.fdes:
                why='FDE '+str(t.elf.fdes[a]['end']-a)+' B'
            elif label:
                why='import'
            else:
                why=t.section(a)
            ds.append(dict(**new,resolved=to,extent=why))
            if i32(source,k):
                historic.append([k,i32(source,k)])
            bad=bytearray(code)
            bad[k]^=1
            check(not bp.compare(bad,observed,[])['raw_equal'],'damaged displacement')
            mutated.append(k)
            for wrong in plan['alternatives'].get(str(k),[]):
                bad=bytearray(code)
                pack_into('<i',bad,k,wrong-pc-k-4-new['tail'])
                check(not bp.compare(bad,observed,[])['raw_equal'] and
                      bp.compare(bad,observed,fields)['relocation_qualified'],'alternate target')
                alternate.append([k,wrong])
        for i in range(n):
            damaged=bytearray(code)
            damaged[i]^=1
            check(not bp.compare(damaged,observed,[])['raw_equal'],'one-bit corruption')
            inside=any(r['offset']<=i<r['offset']+4 for r in fields)
            check(bp.compare(damaged,observed,fields)['relocation_qualified']==inside,'old masks')
        reject(lambda:bp.compare(code[:-1],observed,[]))
        for delta in (-1,1):
            check(not bp.compare(code,t.read(pc+delta,n),[])['raw_equal'],'slid caller')
        tests[hex(pc)]=dict(slides=2,truncated=1,flips=n,mutated_fields=mutated,alternatives=alternate)
        rows.append(dict(id=r['id'],start=pc,end=r['end'],target_body_sha256=sha(observed),
                     component=r['component'],dependency=r.get('dependency'),source_offset=len(payload),
                     source_length=n,source_body_sha256=sha(code),fde=frame['fde'],lsda=frame['lsda_va'],
                     target_hex=observed.hex(),fields=ds,retained=plan['retained'],
                     nonzero_historical_words=historic,before=oldcmp,after=newcmp))
        payload.extend(code)
    total=dict(before=sum(r['before']['raw_equal_bytes']for r in rows),after=len(payload),
               words=sum(len(r['fields'])for r in rows),data=len(data),
               historical_nonzero=sum(len(r['nonzero_historical_words'])for r in rows),
               retained=sum(len(r['retained'])for r in rows),controls=sum(len(v['alternatives'])for v in tests.values()))
    check([total[k]for k in ('before','after','words','data','controls')]==[2843,3098,71,105,98],'totals '+str(total))
    print('PASS raw code, four source data objects and rejection controls',total)
    return {'placed.bin':bytes(payload),'data.bin':data,
            'comparison.json':canon(dict(target_sha256=NODE,base=BASE,prediction=FROZEN,records=rows,
                                         data_records=extra,totals=total)),
            'controls.json':canon(dict(compiler=compiled,tests=tests,serializer=verify.summary([typed])))}


def main():
    plan=blinded()
    outputs=evaluate(plan)
    for name,b in outputs.items():
        if sys.argv[1:]==['--record']:
            (HERE/name).write_bytes(b)
        else:
            check(not sys.argv[1:] and (HERE/name).read_bytes()==b,'replay '+name)
        print(sha(b),name)


if __name__=='__main__':
    main()
