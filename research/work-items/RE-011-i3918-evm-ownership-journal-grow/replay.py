#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target inspection and authored Rust execution only; offline/no args."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
from static_compare import compare,sha
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[2]; MASK=(1<<64)-1

def run(cmd,**kw):
    p=subprocess.run(cmd,cwd=ROOT,text=True,capture_output=True,timeout=60,**kw)
    if p.returncode: raise AssertionError((cmd,p.returncode,p.stdout,p.stderr))
    return p.stdout

def build(folder,source):
    folder.mkdir();(folder/'grow.rs').write_text(source, encoding="utf-8")
    (folder/'driver.rs').write_text((HERE/'driver.rs').read_text(encoding="utf-8"), encoding="utf-8")
    flags=['rustc','--edition=2024','-O','-C','codegen-units=1','--remap-path-prefix',str(folder)+'=journal-packet']
    obj=folder/'grow.o';exe=folder/'driver'
    run(flags+['--crate-type=lib','--emit=obj',str(folder/'grow.rs'),'-o',str(obj)])
    run(flags+[str(folder/'driver.rs'),'-o',str(exe)])
    return obj,exe

def fixtures():
    caps=set(range(65))
    for bit in range(1,64):
        for delta in [-1,0,1]:caps.add((1<<bit)+delta)
    caps.update([MASK,MASK-1,(1<<63)-1,((1<<63)-1)//88,((1<<63)-1)//88+1])
    # No payload dereference by this wrapper: numeric pointer tokens exercise
    # register and output ownership, not an allocator or invalid dereference.
    cases=[]
    for cap in sorted(caps):
        for length in sorted(set([0,cap,MASK])):
            for tag in [0,2,0xffffffff]:
                for ptr in [8,0x123456789abcdef0]:
                    cases.append([cap,ptr,length,tag,ptr^0xfedcba9876543210,MASK])
    errors=[[c,8,l,1,a,b] for c in [0,1,2,3,4,1<<32,(1<<63)-1,1<<63,MASK]
            for l in [0,c] for a,b in [(0,0),(8,88),(MASK,MASK)]]
    return cases,errors

def encode(xs):return ''.join(' '.join(f'{x:x}' for x in row)+'\n' for row in xs)
def expected(row):
    cap,ptr,length,tag,a,b=row
    if tag==1:return f'error {cap:x} {ptr:x} {length:x} {a:x} {b:x}\n'
    # Independent unbounded-integer arithmetic then reduction to a machine word.
    doubled=(cap+cap)%(1<<64);new=4 if doubled<4 else doubled
    return f'ok {new:x} {a:x} {length:x}\n'

def main():
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    version=run(['rustc','--version']).strip();assert version.startswith('rustc 1.95.0 ')
    cases,errors=fixtures();data=encode(cases);wanted=''.join(map(expected,cases))
    source=(HERE/'grow.rs').read_text(encoding="utf-8");(ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work',prefix='journal33-') as tmp:
        tmp=Path(tmp);obj,exe=build(tmp/'one',source);obj2,exe2=build(tmp/'two',source)
        assert obj.read_bytes()==obj2.read_bytes();assert exe.read_bytes()==exe2.read_bytes()
        static,raw=compare(ROOT,obj)
        output=run([str(exe)],input=data);assert output==wanted
        failures=''
        for row in errors:
            line=run([str(exe)],input=encode([row]));assert line==expected(row);failures+=line
        rejected=[]
        # Same-extent byte controls are applied only to authored object slices.
        # They must fail instruction correspondence after target authentication.
        for name,offset,value in [('minimum',0x17,5),('alignment',0x28,4),('stride',0x2e,87),
                ('error-tag',0x3e,2),('error-branch',0x44,0x75),('pointer-destination',0x49,16),
                ('capacity-source',0x4c,0x3b),('error-second-word',0x59,8)]:
            try:compare(ROOT,obj,(offset,value))
            except (AssertionError,IndexError):rejected.append(name)
            else:raise AssertionError('static control survived: '+name)
        semantic=[]
        for name,old,new in [('minimum','.max(4)','.max(5)'),('stride','capacity, 8, 88','capacity, 8, 80'),
            ('alignment','capacity, 8, 88','capacity, 16, 88'),('error-tag','tag == 1','tag == 2'),
            ('error-order','grow_error((*result).first, (*result).second)','grow_error((*result).second, (*result).first)'),
            ('failure-publication','if (*result).tag == 1 {','if (*result).tag == 1 { (*journal).capacity = capacity;'),
            ('length-clobber','(*journal).capacity = capacity;','(*journal).capacity = capacity; (*journal).length = 0;'),
            ('pointer-clobber','(*journal).pointer = (*result).first','(*journal).pointer = (*result).second')]:
            assert old in source;mo,me=build(tmp/name,source.replace(old,new))
            try:compare(ROOT,mo)
            except (AssertionError,StopIteration):pass
            else:raise AssertionError('structural mutant survived: '+name)
            rows=errors if name in ('error-order','failure-publication') else cases
            witness=None
            # Error cases need isolated processes; success inputs use one stream.
            batches=[[row] for row in rows] if name in ('error-order','failure-publication') else [rows]
            for batch in batches:
                p=subprocess.run([str(me)],input=encode(batch),text=True,capture_output=True,cwd=ROOT,timeout=10)
                if p.returncode or p.stdout!=''.join(map(expected,batch)):
                    witness={'name':name,'exit':p.returncode,'first_input':batch[0]};break
            assert witness is not None,name
            semantic.append(witness)
        report=dict(rustc=version,static=static,two_builds_equal=True,object_sha256=sha(obj.read_bytes()),
            executable_sha256=sha(exe.read_bytes()),success_cases=len(cases),failure_cases=len(errors),
            input_sha256=sha((data+encode(errors)).encode()),output_sha256=sha((output+failures).encode()),
            static_controls=rejected,semantic_controls=semantic)
        formatted=json.dumps(report,indent=2,sort_keys=True)+'\n'
        if '--record' in sys.argv:
            (HERE/'results.json').write_text(formatted, encoding="utf-8");(HERE/'disassembly.txt').write_text(raw, encoding="utf-8")
        else:
            assert formatted==(HERE/'results.json').read_text(encoding="utf-8")
            assert raw==(HERE/'disassembly.txt').read_text(encoding="utf-8")
        print(f'PASS: {len(cases)} success cases, {len(errors)} failure cases; 8 static and 8 compiled controls rejected; 27/26 target/source instructions accounted for; two builds identical')
if __name__=='__main__':main()
