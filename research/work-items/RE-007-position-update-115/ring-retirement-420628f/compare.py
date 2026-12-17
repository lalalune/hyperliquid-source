"""Interpret the two ring exits with stack descriptors from successful passes."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from pathlib import Path
import hashlib, subprocess, sys
md=Cs(CS_ARCH_X86,CS_MODE_64)
md.detail=True
with open('artifacts/node/115/hl-node','rb') as f:
    f.seek(0x4205f50-4096)
    body={i.address:i for i in md.disasm(f.read(0x678),0x4205f50)}
def retirement(owner,cap):
    pc,end=((0x420626f,0x42062c6) if owner=='Snapshot' else (0x42064f5,0x4206546))
    stack={8:2,16:cap,24:0x12345000}
    result=''
    while pc!=end:
        i=body[pc]
        pc+=i.size
        a=i.operands
        if i.mnemonic=='cmp': z=stack[a[0].mem.disp]==a[1].imm
        elif i.mnemonic=='mov':
            if i.reg_name(a[0].reg)=='rax': rax=stack[a[1].mem.disp]
            else: rdi=stack[a[1].mem.disp]
        elif i.mnemonic=='test': z=rax==0
        elif i.mnemonic=='shl': rax<<=a[1].imm
        elif i.mnemonic=='lea':
            assert i.op_str=='rsi, [rax + rax*8]'
            size=rax+rax*a[1].mem.scale
        elif i.mnemonic=='xor': assert i.op_str=='edx, edx'
        elif i.mnemonic=='call':
            assert pc+a[0].mem.disp==0x64df4a0 and rdi==stack[24]
            result+=f'{owner}={size} '
        elif i.mnemonic in ('jmp','je','jne'):
            if i.mnemonic=='jmp' or (i.mnemonic=='je')==z: pc=a[0].imm
        else: raise AssertionError(i)
    return result
cases=[]
want=[]
for kind in range(4):
    for n in [0,1,11,31,32,64]:
        for m in [0,1,11,31,32,33,64]:
            if (kind&1 and not n) or (kind&2 and not m): continue
            for spare in [0,7]:
                for shift in sorted({0,n//2,n}):
                    cases.append(f'{n} {n+3} {m} {m+spare} {shift} {kind}')
                    hit=min(m,n-shift)
                    # 0x3ce5e55 tests after each removal, including misses.
                    cap=m+spare
                    if kind&2:
                        cap=0
                        for k in range(n):
                            left=m-min(m,max(0,k+1-shift))
                            if left<32:
                                cap=left
                                break
                    snap='' if kind&1 else retirement('Snapshot',n)
                    want.append(snap+retirement('Source',cap)+str(n+m-hit))
out=subprocess.check_output([sys.argv[1]],input='\n'.join(cases)+'\n',text=True)
got=out.splitlines()
assert len(got)==len(want)
for case,a,b in zip(cases,got,want):
    assert a==b,(case,a,b)
print(len(cases),'cases',out.count('Snapshot'),'snapshot',out.count('Source'),'source',hashlib.sha256(out.encode()).hexdigest())
assert hashlib.sha256(out.encode()).hexdigest()=='4832898397a2cb899633b2c9679b573d8dbcf2c4c9dfec012a41d3576a4bcbed'
