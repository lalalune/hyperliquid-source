"""Check the frozen plan first. Only then examine previous rows and all 52 withheld spans."""
from copy import deepcopy
from functools import cache
import json
import sys
from struct import pack,pack_into

from redact import (NODE,TARGET,HERE,sha,check,canon,inputs,ROOTS,DEBUG,FOUR,LIST,SHELL,
                    DROP,FMT,FMT2,SMALL,TRY,ERROR,operands,i32)
from objects import encode,ROLES,validate,u
from predict import predict
from references import verify,refs,replay
from byte_progress import compare

FROZEN='f6ab4f70527872c1b01d3dfa504307a5a3105043d1c27780687724e1be9ea972'
PRIOR='a75b51a99d25661bbe74bc854e1bbaf11841283f'


def load(name):
    return json.loads((HERE/name).read_bytes())


def check_prediction():
    fixed=(HERE/'prediction.json').read_bytes()
    check(sha(fixed)==FROZEN,"frozen prediction")
    for fill in (0x55,0xcc):
        check(predict(fill)==fixed,"replay changed placement")
    result=json.loads(fixed)
    check(result['node']==NODE and len(result['hidden'])==51,"hidden ranges")
    print("PASS both redactions, 17 text regions, 17 index rows, 16 frame gaps, one exception span",FROZEN)
    return result


@cache
def source(path):
    from pathlib import Path
    return Path(path).read_bytes()


@cache
def mask(path):
    return json.loads(source(path))


def old_fields(old,obj):
    s=old['source']
    check(s==obj['source'],"source pointer")
    b=source(s['path'])
    check(sha(b)==obj['source_sha256'],"old object payload")
    n=old['end']-old['start']
    check(s['encoding'] in ['hex','binary'] and s.get('length',n)==n,"source extent")
    if s['encoding']=='hex':
        b=bytes.fromhex(b.decode())
    check(b[s['offset']:s['offset']+n]==obj['raw'],"source geometry")
    rel=old['relocations']
    check(sha(source(rel['path']))==obj['mask_sha256'],"previous mask")
    fields=mask(rel['path'])
    for k in rel['pointer']:
        fields=fields[k]
    check([[f['offset'],f.get('kind',f.get('type')),f['addend']]for f in fields]
          ==obj['fields'],"mask fields")
    return fields


def reject(fn):
    try:
        fn()
    except (ValueError,KeyError):
        return
    raise ValueError("unexpected acceptance")


def flip(a,b):
    check(a==b,"not equal before controls")
    for k in range(len(a)):
        bad=bytearray(a)
        bad[k]^=1
        check(bad!=b,"metadata bit flip")
    return len(a)


def metadata(t,pc,actual,plan,real):
    frame=t.elf.frame(pc)
    check([frame['range'],frame['cie_va'],frame['fde'],frame['lsda_va']]==
          [len(actual),plan['cie'],plan['windows']['fde']['address'],
           plan['windows'].get('lsda',{}).get('address')],"frame addresses")
    cfi=real['frame']
    changed=[k for k in u.FIELDS if canon(encode(frame[k]))!=canon(cfi[k])]
    if changed==['cfa']:
        a=frame['cfa']
        b=bytes.fromhex(cfi['cfa'])
        check(abs(len(a)-len(b))==4 and a[:u.program_end(a)]==b[:u.program_end(b)],"changed CFI")
    else:
        check(not changed,"compiler unwind disagreement "+hex(pc)+str(changed))
    check(canon(frame['sites'] or [])==canon(plan['sites']),"LSDA call sites")
    windows=[]
    count=0
    for tag,r in plan['windows'].items():
        addr=r['address']
        expected=bytes.fromhex(r['hex'])
        found=t.read(addr,len(expected))
        count+=flip(expected,found)
        for delta in (-1,1):
            check(expected!=t.read(addr+delta,len(expected)),"metadata slide")
        windows.append(dict(kind=tag,address=addr,size=len(expected),sha256=sha(found),exact=True))
    return dict(windows=windows,compiler_frame_differences=changed),count


def collect(result):
    import capstone
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail=True
    c=inputs()
    old=load('previous.json')
    check([r['start'] for r in old]==list(ROOTS),"registry order")
    objects={}
    for name in ('file','shared','profile'):
        objects[name]=load(name+'-objects.json')
        validate(objects[name],name)
    source.cache_clear()
    check(sha(TARGET.read_bytes())==NODE,"target hash")
    t=refs.Target()
    typed=replay(t,load('alternatives.json'))
    check(canon(typed)==(HERE/'records.json').read_bytes(),"saved references")
    records={int(r['start'],16):r for r in typed}
    rows,controls=[],{}
    payload=bytearray()
    for row in old:
        pc=row['start']
        obj=c[pc]
        n=len(obj['raw'])
        p=result['plan'][hex(pc)]
        rule=objects['profile'][ROLES[pc]]
        check(row['end']==pc+n==t.elf.fdes[pc]['end'] and row['target']=='node115',"FDE coverage")
        actual=t.read(pc,n)
        placed=bytes.fromhex(p['code'])
        check(sha(placed)==p['sha256']==row['target_body_sha256']==sha(actual),"caller digest")
        fields=old_fields(row,obj)
        before=compare(obj['raw'],actual,fields)
        after=compare(placed,actual,[])
        check(before['relocation_qualified'] and not before['raw_equal'] and after['raw_equal'],
              "raw caller")
        record=records[pc]
        check(record['sha256']==sha(obj['raw']) and record['bytes']==n,"unlinked reference")
        destinations=operands(md,actual,pc)
        dissent=[]
        rejected=[]
        independent=[]
        for j,(rel,field,ref) in enumerate(zip(fields,p['fields'],record['fields'],strict=True)):
            a=field['destination']
            k=field['offset']
            check((k,field['kind'],field['addend'])==
                  (ref['offset'],ref['kind'],-4) and ref['delta']==0,
                  "field geometry")
            check(i32(actual,k)==field['word'] and pc+k+4+i32(actual,k)==a==destinations[k],
                  "operand")
            dest,label=t.destination(pc,k,field['kind'],0)
            check((label or hex(dest))==ref['to'],"disassembly vs checker")
            if 'callee' in field:
                check(field['callee']==dest,"RELATIVE addend")
            broken=deepcopy(record)
            broken['fields'][j]['to']='0x0'
            reject(lambda:verify.check(t,broken))
            rejected.append(k)
            if ref['class'] not in refs.SAME:
                dissent.append([k,ref['class']])
            independent.append(dict(**field,target=ref['to'],reference_class=ref['class']))
        if pc in (SHELL,TRY,ERROR):
            value=t.read(p['fields'][0]['destination'],16).hex()
            check(value==rule['type_id']==result['graph']['downcasts'][str(pc)]['bytes'],
                  "typed constant")
            for name in ('file','shared'):
                check((objects[name][ROLES[pc]]['type_id']==value)==(pc!=SHELL),
                      "QuoteError negative build")
        if pc==DEBUG:
            check(fields[0]['destination']!=p['fields'][0]['destination'],"old Debug referent")
        for i in range(n):
            damaged=bytearray(placed)
            damaged[i]^=1
            check(not compare(damaged,actual,[])['raw_equal'],"code bit flip")
            inside=any(f['offset']<=i<f['offset']+4 for f in fields)
            check(compare(damaged,actual,fields)['relocation_qualified']==inside,"historical mask")
        alternatives=[]
        for k,choices in p['alternatives'].items():
            for dest in choices:
                k=int(k)
                q=int(dest,16)
                if q==destinations[k]:
                    continue
                buf=bytearray(placed)
                pack_into('<i',buf,k,q-pc-k-4)
                check(not compare(buf,actual,[])['raw_equal'] and
                      compare(buf,actual,fields)['relocation_qualified'],"peer substitution")
                alternatives.append([k,q])
        for addr in (pc-1,pc+1):
            check(not compare(placed,t.read(addr,n),[])['raw_equal'],"slid caller")
        reject(lambda:compare(placed[:-1],actual,[]))
        meta,count=metadata(t,pc,actual,p['metadata'],rule)
        controls[hex(pc)]=dict(code_bit_flips=n,metadata_bit_flips=count,
            wrong_reference=rejected,alternate_placements=alternatives,header_slides=2*len(meta['windows']),
            truncated=1,caller_slides=2)
        rows.append(dict(id=row['id'],component=row['component'],dependency=row.get('dependency'),
            start=pc,end=pc+n,source_offset=len(payload),source_length=n,role=ROLES[pc],
            source_body_sha256=sha(placed),target_body_sha256=sha(actual),target_hex=actual.hex(),
            before=before,after=after,fields=independent,metadata=meta,dissent=dissent))
        payload.extend(placed)
    equal=sum(r['before']['raw_equal_bytes']for r in rows)
    totals=dict(code_bytes=len(payload),before=equal,gain=len(payload)-equal,
            fields=sum(len(r['fields'])for r in rows),metadata=sum(r['metadata_bit_flips']for r in controls.values()),
            classifier_equal=sum(not r['dissent']for r in rows),
            distinct_alternatives=sum(len(r['alternate_placements'])for r in controls.values()))
    check([totals[k]for k in ('code_bytes','before','fields','metadata','classifier_equal')]==
          [908,786,31,681,15],"total drift "+str(totals))
    print('PASS caller bytes, raw field placements, unmasked unwind and single-bit recovery',totals)
    return {'placed.bin':bytes(payload),'controls.json':canon(controls),
            'comparison.json':canon(dict(baseline=PRIOR,target_sha256=NODE,
                       prediction_sha256=FROZEN,records=rows,totals=totals))}


if __name__=='__main__':
    result=check_prediction()
    outputs=collect(result)
    for name,raw in outputs.items():
        if sys.argv[1:]==['--record']:
            (HERE/name).write_bytes(raw)
        else:
            check(not sys.argv[1:] and (HERE/name).read_bytes()==raw,"saved output "+name)
        print(sha(raw),name)
