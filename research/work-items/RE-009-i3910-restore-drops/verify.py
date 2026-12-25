#!/usr/bin/env python3
"""Check predictions on disk before revealing any comparison bytes or FDEs."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile
from predict import (elf,HERE,INPUTS,DIGEST,Plan,read,dump,sha,check,blank,at_target,single)


def equal(a,b):
    return sum(x==y for x,y in zip(a,b,strict=True))


def reject(fn):
    try:
        fn()
    except ValueError:
        return
    raise ValueError('negative control accepted')


def altered(buf,i):
    return buf[:i]+bytes([buf[i]^1])+buf[i+1:]


def examine(folder):
    for name in ('prediction.json','placed.bin'):
        blob=(folder/name).read_bytes()
        print('frozen',name,len(blob),sha(blob))
    d=json.loads((folder/'prediction.json').read_text())
    placed=(folder/'placed.bin').read_bytes()
    inputs=json.loads(read(HERE/'inputs.json',INPUTS))
    check(d['inputs_sha256']==INPUTS and d['target_sha256']==DIGEST, 'prediction identity')
    old=read(HERE/'baseline.bin',inputs['baseline_sha256'])
    check(sha(elf.TARGET.read_bytes())==DIGEST,'wrong target')
    with elf.TARGET.open('rb') as f:
        target=ELFFile(f)
        sec=target.get_section_by_name('.text')
        textbase,text=sec['sh_addr'],sec.data()
        sec=target.get_section_by_name('.eh_frame')
        framebase,frame=sec['sh_addr'],sec.data()
    rows,controls,issues=[],Counter(),[]
    totals=Counter()
    for j,r in enumerate(d['records']):
        v,o,n=r['start'],r['source_offset'],r['size']
        row=inputs['functions'][hex(v)]
        check(row['length']==n and row['id']==r['id'], 'body identity')
        va,p=d['hidden'][2*j:2*j+2]
        start,length=struct.unpack_from('<ii',frame,p[0]-framebase+8)
        check(va[0]==v==start+p[0]+8 and n==length and va[1]>=v+n,'FDE extent')
        before=old[row['input_offset']:row['input_offset']+n]
        buf=placed[o:o+n]
        check(sha(buf)==r['sha256'] and sha(before)==row['source']['body_sha256'],'body hash')
        raw=text[v-textbase:v-textbase+n]
        listed=[] if row.get('unchanged') else row['compiler_fields']
        prior=sorted(f['offset'] for f in row['fields'])
        pending=sorted(f['offset'] for f in r['relocations'])
        changed=sorted(f['offset'] for f in r['fields'])
        src=blank(before,listed)
        check(sha(src)==row['compiler_sha256'], 'object source '+hex(v))
        check(sorted(changed+pending)==prior,'remaining compiler sites')
        check(blank(src,listed)==blank(raw,listed),'compiler mismatch')
        check(blank(before,prior)==blank(raw,prior),'prior mismatch')
        check(blank(buf,changed)==before,'proposal changed other bytes')
        for f in r['fields']:
            i=f['offset']
            check(at_target(buf,v,i)==f['destination'], 'field prediction')
            if buf[i:i+4]!=raw[i:i+4]:
                # A failing destination is never read back as a replacement.
                issues.append([hex(v),hex(i),hex(f['destination']),f['basis']])
                continue
            for j in range(i,i+4):
                bad=altered(buf,j)
                check(blank(bad,prior)==blank(buf,prior) and blank(bad,pending)!=blank(buf,pending),
                      'newly unmasked bit flip')
                controls['newly_unmasked_byte_flips']+=1
        check(blank(altered(buf,0),listed)!=blank(buf,listed),'non-relocation flip')
        controls['opcode_flips']+=1
        counts=dict(compiler_raw=equal(src,raw),prior_raw=equal(before,raw),placed_raw=equal(buf,raw),
                    compiler_masked_equal=n-4*len(listed),prior_masked_equal=n-4*len(prior),
                    placed_masked_equal=equal(blank(buf,pending),blank(raw,pending))-4*len(pending),
                    compiler_fields=len(listed),
                    prior_pending_fields=len(prior),placed_fields=len(changed),remaining=len(pending))
        print(hex(v),n,'raw',counts['compiler_raw'],counts['prior_raw'],counts['placed_raw'],
              'pending',len(prior),len(pending),'match',blank(buf,pending)==blank(raw,pending))
        record=dict(id=row['id'],start=v,end=v+n,size=n,source_offset=o,source_body_sha256=sha(buf),
                    target_body_sha256=sha(raw),fde=p[0],fde_range=length,raw_equal=buf==raw,
                    relocations=r['relocations'],**counts)
        rows.append(record)
        if prior:
            totals.update(counts)
            totals['windows']+=1
            totals['bytes']+=n
            totals['exact_windows']+=int(buf==raw)
            totals['exact_bytes']+=n if buf==raw else 0
    check(len(rows)==48 and len(d['hidden'])==96 and len(placed)==sum(r['size'] for r in rows),
          'whole subject inventory')
    print('totals excluding prior exact controls',dict(totals))
    if issues:
        print('rejected predicted fields',len(issues))
        for case in issues: print(*case)
        raise ValueError('rejected prediction')
    print('controls', dict(controls))
    return dump(dict(target_sha256=DIGEST,prediction_sha256=sha((folder/'prediction.json').read_bytes()),
                     placed_sha256=sha(placed),totals_prior_open=totals,controls=controls,records=rows))


if __name__=='__main__':
    folder=Path(sys.argv[1]) if len(sys.argv)>1 else HERE
    if len(sys.argv)==1:
        x=Plan()
        for name,b in x.freeze().items():
            check(b==(folder/name).read_bytes(),'prediction drift '+name)
        for v in x.rows:
            reject(lambda:x.img.at(v,1))
            reject(lambda:x.img.at(x.img.starts[v],1,'.eh_frame'))
        print('rejected reads of 48 hidden functions and 48 hidden FDEs')
        for name in ('dir','rows','cow','split','accum','shlex_reserve'):
            s=x.choices[name]
            check(len(s)>1,'ambiguous sibling inventory')
            reject(lambda:single(s,'no reference distinction'))
        print('rejected six choices without reference evidence')
    result=examine(folder)
    if len(sys.argv)==1:
        check(result==(folder/'records.json').read_bytes(),'record drift')
    else:
        (folder/'records.json').write_bytes(result)
