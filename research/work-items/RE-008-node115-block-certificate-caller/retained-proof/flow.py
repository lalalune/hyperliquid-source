"""Static CFG and attachment/child result stores. No target execution."""
from pathlib import Path
import subprocess,sys,hashlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'retained-header'))
from trace_header import ops,stores,v

seen=set()
todo=[0x4fadcc0]
edges=[]
while todo:
    p=todo.pop()
    if p in seen:
        continue
    seen.add(p)
    i=ops[p]
    if i.mnemonic.startswith('j'):
        dst=i.operands[0].imm
        edges.append((p,dst))
        todo.append(dst)
    if i.mnemonic not in ('jmp','ret'):
        todo.append(p+i.size)
assert seen==set(ops)
print('reachable instructions',len(seen),'jump edges',len(edges))
print([(hex(p),hex(d)) for p,d in edges])
assert [p for p in seen if ops[p].mnemonic=='ret']==[0x4fae063]
assert stores(0x4fadf4b,0x4fadf73)==[(0,1,'0x18'),(1,16,'xmm0'),(17,16,'xmm1')]
assert stores(0x4fadfbd,0x4fae0fb)==[(0,1,'0x19'),(0,1,'0x1b'),(0,1,'0x2e')]
for p,s in {
    0x4fade4e:'mov rax, qword ptr [r12 + r14 + 0x20]',
    0x4faded0:'mov qword ptr [rsp + 0x150], 0x88',
    0x4fadedc:'mov word ptr [rsp + 0x158], 1',
    0x4fadf3c:'add r14, 0x28',0x4fadf45:'je 0x4fade30',
    0x4fadf4b:'movdqu xmm0, xmmword ptr [r12 + r14 - 0x28]',
    0x4fadf52:'movdqu xmm1, xmmword ptr [r12 + r14 - 0x18]',
    0x4fadfc6:'mov rax, qword ptr [r15 + 0x20]',
    0x4fadfdc:'jne 0x4fae04b',0x4fae013:'add rsi, 0x28',0x4fae024:'add rdx, 0x20',
    0x4fae069:'je 0x4fae07c',0x4fae074:'jne 0x4fae082',
    0x4fae0ae:'call 0x57e8d40',0x4fae0b3:'lea rax, [r15 + 0xa0]',
    0x4fae0ba:'add r15, 0x50',0x4fae0d0:'cmovne r15, rax',
    0x4fae0d7:'inc rax',0x4fae0da:'mov rcx, 0xffffffffffffffff',
    0x4fae0e1:'cmovne rcx, rax',0x4fae0e5:'mov rdi, r14',
    0x4fae0e8:'mov rsi, r13',0x4fae0eb:'mov rdx, r12',
    0x4fae0f1:'call 0x4fae100',0x4fae0f6:'jmp 0x4fae04f',
    0x4fae04f:'mov rax, r14',
}.items():
    actual=ops[p].mnemonic+' '+ops[p].op_str
    assert actual==s,(hex(p),actual)
rows=subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True).splitlines()
for p,d in [(0x4fadee9,0x5cda910),(0x4fadefa,None),(0x4fadf0d,0x5cdad40)]:
    op=ops[p]
    assert op.mnemonic=='call'
    slot=p+op.size+op.disp
    row,=[r for r in rows if r.startswith(f'{slot:016x} ')]
    print(row)
    if d is None:
        assert 'memcpy@GLIBC_2.14' in row
    else:
        assert 'R_X86_64_RELATIVE' in row and int(row.split()[-1],16)==d
        a,b=v.fde(d)
        assert a==d
        print('callee',hex(a),hex(b),hashlib.sha256(v.read(a,b-a)).hexdigest())
