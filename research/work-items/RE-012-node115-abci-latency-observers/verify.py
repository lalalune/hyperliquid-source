"""Bind the configuration, actual observer arguments and both inline intervals."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from construct import HERE, PREVIOUS, PROFILE, SELECT, OBSERVER, SAMPLER, Construct, Slow, require, x
from byte_progress import digest
from cases import cases, row, replay, check
from replay import Timing

SLOTS = {0x64ebbc8:SAMPLER, 0x64e1020:OBSERVER, 0x64e1008:SELECT, 0x64e0918:0x64f06c0,
         0x64df6e8:0x141e3a0, 0x64e0f98:0x1546700, 0x64df480:0x6355830, 0x64df4a0:0x635de30,
         0x64e0990:0x1629690, 0x64e0ab8:0x1629fb0, 0x64e1010:0x1547530, 0x64e0fc0:0x162a290}


def facts(im):
    def read(va,n):
        i=im.offset(va)
        return im.blob[i:i+n]
    r=im.relative()
    for slot,pc in SLOTS.items():
        require(r[slot]==pc, 'changed binding')
    require((0x64df508,6,0,7) in im.relocations(), 'copy import')
    offset=im.named['.dynsym']['offset']+24*7
    name=im.named['.dynstr']['offset']+struct.unpack_from('<I',im.blob,offset)[0]
    require(im.blob[name:name+7]==b'memcpy\0','copy name')
    txt,blob=im.text_bytes()
    at=-1
    calls=[]
    while (at:=blob.find(b'\xff\x15',at+1))!=-1:
        pc=txt+at
        if pc+6+struct.unpack_from('<i',blob,at+2)[0]==0x64ebbc8:
            calls.append(pc)
    require(calls==[0x5a3468a,0x5a6e22a],'sampler slots')
    for pc,raw in {0x1547aa7:'488b6b78488bb380000000',0x1547bf2:'48c743100100000048896b1848897320',
                   0x15475b1:'80bb5c02000001',0x15475ba:'b932000000'}.items():
        require(read(pc,len(raw)//2).hex()==raw, f'counts {pc:#x}')
    require(0x5a34d1c+struct.unpack('<i',read(0x5a34d18,4))[0]==0x64e0990 and
            read(0x5a34d16,2)==b'\xff\x15','slow clock')
    fdes=[]
    for pc in [SAMPLER,OBSERVER,SELECT,0x1547530,0x1546700,0x5a34440,0x5a6e1e0]:
        _,end=im.exact_fde(pc)
        fdes.append([hex(pc),hex(end),im.offset(pc),digest(read(pc,end-pc))])
    spans=[(a,b) for a,b,_ in PROFILE.values()] + [(0x5a34d11,0x5a34dcc),(0x4671d0,0x4671d0+79*8)]
    for pc in (SAMPLER,OBSERVER,SELECT):
        spans.append(im.exact_fde(pc))
    names=[]
    for tag in range(79):
        pair=[]
        for addr in [0x63f8788+16*tag,0x6410ce8+16*tag]:
            length,=struct.unpack('<Q',read(addr+8,8))
            pair.append(read(r[addr],length).decode())
        require(pair[0]==pair[1], 'configuration spelling')
        names.append(pair[0])
    require(len(set(names))==79,'distinct configurations')
    return dict(slots={hex(k):hex(v) for k,v in SLOTS.items()},calls=list(map(hex,calls)),
                spans={hex(a):read(a,b-a).hex() for a,b in spans},fdes=fdes,names=names)


def corrupt(im, expected, rows, observations):
    changes={0x5a34681:(0x0b,0x03),0x5a6e221:(0x2b,0x33),0x51c9d17:(0x95,0x9d),
             0x51c9d72:(1,0),0x51c9dca:(0xba,0xc2),0x51c9dde:(1,0),0x51c9ded:(0x60,0x68),
             0x51c9e62:(0x60,0x68),0x51c9e96:(0,1),0x51c9e9e:(0x20,0x28),
             0x51c9ea8:(0xb0,0xaf),0x1548dde:(0x5d,0x5c),0x1548e11:(0,1),
             0x1548e37:(0xe8,0xe9),0x1548cc4:(0x59,0x58),0x15474e6:(0x48,0x49),
             0x5a34d25:(0x84,0x85),0x5a34d99:(0x5d,0x5f),0x5a34d9c:(1,2),0x5a34dc3:(8,4)}
    controls={}
    for pc,(before,after) in changes.items():
        require(im.blob[im.offset(pc)]==before,f'control byte {pc:#x}')
        slow=0x5a34d1c<=pc<0x5a34dcc
        probe=(Slow if slow else Construct)(im,{pc:after})
        for key in (range(len(rows)) if slow else expected):
            reason='output'
            try:
                if slow:
                    if replay(probe,key,rows[key])==observations[key]:
                        continue
                elif probe.build(*key)==expected[key]:
                    continue
            except (ValueError, x.Halt) as exc:
                reason=str(exc)
            controls[hex(pc)]=dict(before=before,after=after,first_case=key,reason=reason)
            break
        require(hex(pc) in controls,f'missed mutation {pc:#x}')
    return controls


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('clients',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    im=x.load_image()
    info=facts(im)
    ctor=Construct(im)
    expected={(d,t):ctor.build(d,t) for d in PROFILE for t in range(79)}
    slow,fast=Slow(im),Timing(im)
    rows=list(cases())
    observations=[]
    eligible=[]
    for i,case in enumerate(rows):
        a,b=replay(fast,i,case),replay(slow,i,case)
        require(a==b, f'interval mismatch {i}')
        observations.append(a)
        if len(a[0])==3 and i<731:
            eligible.append(i)
    info['controls']=corrupt(im,expected,rows,observations)
    samples=[eligible[i*(len(eligible)-1)//78] for i in range(79)]
    inputs=[f'{d} {t} '+row(samples[t],rows[samples[t]])[0] for d,t in expected]
    data=('\n'.join(inputs)+'\n').encode()
    a,b=args.clients
    require(not a.samefile(b),'duplicate build')
    outputs=[]
    for path in (a,b):
        require(path.name=='abci_observers' and path.resolve().is_relative_to(HERE.parents[2]/'work'),
                'expected local test binary')
        with tempfile.TemporaryDirectory(dir=path.parent) as home:
            outputs.append(subprocess.check_output([path,home],input=data))
    require(outputs[0]==outputs[1],'build drift')
    results=outputs[0].decode().splitlines()
    require(len(results)==len(expected),'profile count')
    lines=['input\tconfiguration\tdirectory\tday\tobservers\tflushed_record']
    for input_line, key, result in zip(inputs,expected,results):
        name,directory,day,metrics,record=result.split('\t')
        d,tag=key
        idx=samples[tag]
        target=observations[idx]
        log,observers=expected[key]
        require(name==info['names'][tag] and directory==log, 'configuration or log')
        require(day==rows[idx][3][0][:10].replace('-',''), 'finish bucket')
        actual=json.loads(metrics)
        require([fields[:4] for fields in actual]==observers, f'observer initialization {d} {tag}')
        require([fields[4:6] for fields in actual]==[[1,1]]*3,'count or calls')
        values=[[k,fields[6]] for k,fields in zip('IBA',actual)]
        check(json.dumps(values)+'\t'+record,target)
        lines.append(input_line+'\t'+result)
    summary=dict(target_sha256=x.SHA256,profiles=len(results),constructor_steps=ctor.steps,
                 constructor_sites=len(ctor.seen),interval_cases=len(rows),slow_steps=slow.steps,
                 fast_steps=fast.steps,mutations=len(info['controls']),input_sha256=digest(data),
                 output_sha256=digest(outputs[0]))
    bindings={p.name:digest(p.read_bytes()) for p in (PREVIOUS/'replay.py',PREVIOUS/'cases.py')}
    doc=dict(**summary,**info,prior=bindings)
    for file,value in [('records.json',json.dumps(doc,indent=2)+'\n'),('cases.tsv','\n'.join(lines)+'\n')]:
        path=HERE/file
        if args.write:
            path.write_text(value)
        require(path.read_text()==value, f'drift {file}')
    print(json.dumps(summary,sort_keys=True))


if __name__=='__main__':
    main()
