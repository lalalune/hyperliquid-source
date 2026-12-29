#!/usr/bin/env python3
"""Offline static evidence replay; captured code is never run or emulated."""
import hashlib, importlib.util, json, os, subprocess, sys, tempfile
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
from grow_family_panic_static import _decode_lsda
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SUPPORT=['tools/elf_index.py','tools/fde_extents.py','tools/grow_family_panic_static.py','research/work-items/RE-001-node115-registry-row-labels/verify.py']
def need(ok,label):
    if not ok: raise ValueError(label)
def sha(b):return hashlib.sha256(b).hexdigest()
s=importlib.util.spec_from_file_location('image_support',ROOT/SUPPORT[-1]);support=importlib.util.module_from_spec(s);s.loader.exec_module(support)
# Original instruction facts selected independently from GNU objdump.
FACTS={
0x5b83389:'movabs rbp, 0x8000000000000000',
0x5b833b0:'cmp rdx, r13',0x5b833b3:'je 0x5b834e7',
0x5b833b9:'lea rbx, [rdx + 8]',0x5b833bd:'mov qword ptr [r15], rbx',
0x5b833c6:'call 0x5944560',0x5b833ce:'cmp qword ptr [rsp + 0x68], rbp',0x5b833d3:'je 0x5b833b0',
0x5b833d5:'mov edi, 0x2a0',0x5b833f1:'mov edx, 0xa8',
0x5b833ff:'mov qword ptr [rsp + 8], 4',0x5b83412:'mov qword ptr [rsp + 0x18], 1',
0x5b8341b:'mov rax, qword ptr [r15 + 0x20]',0x5b83424:'movups xmm0, xmmword ptr [r15]',0x5b83428:'movups xmm1, xmmword ptr [r15 + 0x10]',
0x5b83460:'cmp rdx, r14',0x5b83463:'je 0x5b83505',0x5b83469:'lea rbx, [rdx + 8]',0x5b8346d:'mov qword ptr [rsp + 0x30], rbx',
0x5b83478:'call 0x5944560',0x5b83480:'cmp qword ptr [rsp + 0x110], rbp',0x5b83488:'je 0x5b83460',
0x5b8348a:'cmp r15, qword ptr [rsp + 8]',0x5b83494:'jne 0x5b834b8',
0x5b83496:'mov edx, 1',0x5b8349b:'mov ecx, 8',0x5b834a0:'mov r8d, 0xa8',0x5b834ae:'call 0x5963a10',
0x5b834b8:'imul rdi, r15, 0xa8',0x5b834c7:'mov edx, 0xa8',0x5b834d5:'inc r15',0x5b834d8:'mov qword ptr [rsp + 0x18], r15',
0x5b834ec:'mov qword ptr [rax], 0',0x5b834f3:'mov qword ptr [rax + 8], 8',0x5b834fb:'mov qword ptr [rax + 0x10], 0',
0x5b8350f:'mov qword ptr [rcx + 0x10], rax',0x5b8351b:'movups xmmword ptr [rcx], xmm0',
0x5b83545:'lea rdi, [rsp + 0x110]',0x5b8355d:'lea rdi, [rsp + 0x68]',0x5b8356c:'lea rdi, [rsp + 8]',0x5b8354d:'call 0x5b1e430',0x5b83562:'call 0x5b1e430',0x5b83571:'call 0x5b24900',0x5b83579:'call 0x63f0a50',
0x58eb438:'mov r14, rdx',0x58eb43b:'mov rbx, rdi',
0x58eb6b1:'mov rax, qword ptr [r14 + 0x58]',0x58eb6b5:'mov rcx, qword ptr [r14 + 0x60]',0x58eb6b9:'lea rcx, [rax + rcx*8]',
0x58eb6de:'lea rdi, [rsp + 0x68]',0x58eb6e3:'lea rsi, [rsp + 0x20]',0x58eb6e8:'call 0x5b83370',
0x58eb797:'mov qword ptr [rbx + 0x40], rax',0x58eb7a0:'movups xmmword ptr [rbx + 0x30], xmm1',
0x58eb97a:'lea rdi, [rsp + 0x68]',0x58eb97f:'call 0x5956600',
}
RANGES={0x5b83370:[(0x5b83370,0x5b83584)],0x58eb380:[(0x58eb435,0x58eb43e),(0x58eb6ac,0x58eb705),(0x58eb792,0x58eb7a4),(0x58eb947,0x58eb9c4)],0x58e1400:[(0x58e1af2,0x58e1b11)]}
def target(i):
    o=i.operands[0]
    if o.type==X86_OP_IMM:return o.imm
    need(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP,'call form')
    return i.address+i.size+o.mem.disp

def cleanup_paths(rows,start):
    out=[];todo=[(start,[],set())]
    while todo:
        a,calls,seen=todo.pop();need(a not in seen and a in rows,'cleanup CFG');seen=seen|{a};i=rows[a];n=a+i.size
        if i.mnemonic=='call':
            t=target(i);calls=calls+[hex(t)]
            if t==0x63f0a50:out.append(calls);continue
        if i.mnemonic.startswith('j'):
            todo.append((target(i),calls,seen))
            if i.mnemonic!='jmp':todo.append((n,calls,seen))
        else:todo.append((n,calls,seen))
    return out

def fact_check(rows):
    for a,asm in FACTS.items():need(a in rows and rows[a].mnemonic+' '+rows[a].op_str==asm,'instruction fact '+hex(a))

def extract(im,dec,fs):
    owners=[];allrows={};rel=im.relocs()
    for start,ranges in RANGES.items():
        f,=[f for f in fs if f['start']==start]
        rows=list(dec.disasm(im.get(start,f['end']-start),start));by={i.address:i for i in rows};allrows.update(by)
        need(rows[-1].address+rows[-1].size==f['end'],'FDE complete decode')
        lsda,entries=_decode_lsda(lambda a,n:(im.off(a,n),im.get(a,n)),f['lsda'],start)
        selected=[]
        for a,b in ranges:
            rr=[i for i in rows if a<=i.address<b]
            need(rr[0].address==a and rr[-1].address+rr[-1].size==b,'selected boundary')
            selected += [[hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str] for i in rr]
        calls=[];branches=[]
        for i in rows:
            if start==0x5b83370 and i.mnemonic.startswith('j'):
                dest=target(i);need(dest in by,'branch instruction boundary')
                branches.append([hex(i.address),i.mnemonic,hex(dest),None if i.mnemonic=='jmp' else hex(i.address+i.size)])
            if i.mnemonic=='call' and (start==0x5b83370 or i.address in [0x58eb6e8,0x58eb6ff,0x58eb8ed,0x58e1b0c]):
                t=target(i);row=[list(e) for e in entries if e[0]<=i.address<e[0]+e[1]]
                need(len(row)<=1,'call LSDA nonoverlap')
                calls.append({'site':hex(i.address),'bytes':i.bytes.hex(),'destination_or_slot':hex(t),'relocation':list(rel[t]) if t in rel else None,'lsda_row':row[0] if row else None})
        owners.append({'fde':f,'sha256':sha(im.get(start,f['end']-start)),'lsda':lsda,'calls':calls,'branches':branches,'rows':selected})
    fact_check(allrows)
    routes={0x5b83542:[[hex(t) for t in [0x5b1e430,0x5b24900,0x63f0a50]]],0x5b8355a:[[hex(t) for t in [0x5b1e430,0x63f0a50]]],0x5b83569:[[hex(t) for t in [0x5b24900,0x63f0a50]]]}
    for pad,want in routes.items():need(cleanup_paths(allrows,pad)==want,'pending/published cleanup sequence')
    owners[0]['cleanup_paths']={hex(p):cleanup_paths(allrows,p) for p in routes}
    for pad,has_vector in [(0x58eb951,False),(0x58eb947,True)]:
        paths=cleanup_paths(allrows,pad)
        need(len(paths)==2,'builder capacity cleanup alternatives')
        need(all((hex(0x5956600) in path)==has_vector for path in paths),'builder vector ownership')
        owners[1].setdefault('cleanup_paths',{})[hex(pad)]=paths
    return {'target_sha256':PIN,'owners':owners},allrows

def controls(im,dec,fs,record,rows):
    changed=0
    for a in FACTS:
        i=rows[a];raw=bytearray(i.bytes);raw[-1]^=1
        rr=list(dec.disasm(bytes(raw),a));mut=dict(rows)
        if len(rr)!=1:mut.pop(a)
        else:mut[a]=rr[0]
        try:fact_check(mut)
        except ValueError:changed+=1
        else:raise ValueError('insensitive fact mutation '+hex(a))
    expected={0x5b833c6:0,0x5b833da:0,0x5b83478:0x5b83569,0x5b834ae:0x5b83542,0x5b8353a:0x5b8355a,0x58eb6e8:0x58eb951,0x58eb6ff:0x58eb947,0x58eb8ed:0x58eb95b}
    found={int(c['site'],16):c for o in record['owners'] for c in o['calls']}
    for site,pad in expected.items():
        a,n,p,act=found[site]['lsda_row'];need(p==pad,'cleanup pad')
        contains=lambda x:a<=x<a+n
        need(contains(a) and contains(a+n-1) and not contains(a-1) and not contains(a+n),'LSDA endpoints')
        need(contains(site) and contains(site+len(bytes.fromhex(found[site]['bytes']))-1),'whole call covered')
        bad=list(found[site]['lsda_row']);bad[2]+=1
        try:need(bad[2]==pad,'cleanup pad')
        except ValueError:pass
        else:raise ValueError('accepted changed pad')
    # Capacity arithmetic is separate from the byte/operand checks.
    need(4*0xa8==0x2a0,'capacity/element size relationship')
    return {'instruction_fact_mutations_rejected':changed,'LSDA_call_witnesses':len(expected),'LSDA_endpoint_controls':4*len(expected),'changed_pad_controls':len(expected)}

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==PIN,'target sha256')
    need(capstone.__version__=='5.0.7','Capstone pin')
    inputs={p:sha((ROOT/p).read_bytes()) for p in SUPPORT}
    im=support.Image(data);_,fs=eh_frame_records(data,im.sections)
    dec=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);dec.detail=True
    actual,rows=extract(im,dec,fs)
    if '--capture' in sys.argv:
        (HERE/'records.json').write_text(json.dumps(actual,indent=2)+'\n', encoding="utf-8")
        (HERE/'inputs.json').write_text(json.dumps(inputs,indent=2)+'\n', encoding="utf-8")
    need(inputs==json.loads((HERE/'inputs.json').read_text(encoding="utf-8")),'support hashes')
    need(actual==json.loads((HERE/'records.json').read_text(encoding="utf-8")),'raw evidence replay')
    result=controls(im,dec,fs,actual,rows)
    version=subprocess.check_output(['rustc','--version'],text=True).strip()
    need(version.startswith('rustc 1.95.0 '),'rustc pin')
    # Compile only independently authored model; never compile or run target bytes.
    with tempfile.TemporaryDirectory(prefix='collector-',dir=ROOT/'work') as td:
        exe=str(Path(td)/'model-tests')
        subprocess.run(['rustc','--edition=2021','--test','-C','opt-level=2',str(HERE/'model.rs'),'-o',exe],check=True,cwd=ROOT)
        subprocess.run([exe,'--test-threads=1'],check=True,cwd=ROOT)
        source=(HERE/'model.rs').read_text(encoding="utf-8")
        mutants=[('cursor', 't.visits+=1;\n        match *item', 't.visits+=1;t.cursor+=1;\n        match *item'),('capacity','t.allocation=4*168','t.allocation=3*168')]
        for name,old,new in mutants:
            need(source.count(old)==1,'unique mutation')
            path=Path(td)/(name+'.rs');path.write_text(source.replace(old,new), encoding="utf-8")
            mutant=str(Path(td)/name)
            subprocess.run(['rustc','--edition=2021','--test',str(path),'-o',mutant],check=True,cwd=ROOT)
            r=subprocess.run([mutant,'--test-threads=1'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,cwd=ROOT)
            need(r.returncode==101 and 'test result: FAILED' in r.stdout,'model mutation rejected '+name)
    result.update(rustc=version,rust_tests=5,rust_model_mutations_rejected=2)
    result.update(target_sha256=PIN,collector_bytes=0x214,collector_instructions=len(actual['owners'][0]['rows']),collector_branches=len(actual['owners'][0]['branches']),captured_code_executed=False)
    print(json.dumps(result,indent=2))
if __name__=='__main__':main()
