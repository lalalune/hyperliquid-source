"""Decode the complete enclosing FDE and recover result-write spans."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect, ops, v

inspect(0x4fadcc0,[0x57e8970,0x57e8d40,0x4fae100])
assert v.fde(0x4fadcc0)==(0x4fadcc0,0x4fae0fb)
for pc,dst in [(0x4fadcf9,0x4fadd99),(0x4fadd2b,0x4fadda2),
               (0x4fadd35,0x4faddb3),(0x4fadd64,0x4faddb3),(0x4fadddc,0x4fadf73)]:
    assert ops[pc].operands[0].imm==dst
for pc,operand in [(0x4fadce5,'qword ptr [r15 + 0x188], rbp'),
                   (0x4fadd24,'rdi, qword ptr [rax + 0x30]'),
                   (0x4fadd28,'rdi, rcx'),(0x4fadd37,'rdx, 0x11'),
                   (0x4fadd66,'rax, 0x48'),(0x4faddbb,'rsi, [r15 + 0x10]'),
                   (0x4faddd4,'byte ptr [rsp + 0x160], 0x2e')]:
    assert ops[pc].op_str==operand

def stores(start,end):
    rows=[]
    for pc,i in ops.items():
        if start<=pc<end and i.op_str.startswith(('byte ptr [r14','qword ptr [r14','xmmword ptr [r14')):
            dest,src=i.operands
            rows.append((dest.mem.disp,dest.size,i.op_str.split(', ')[1]))
    print(hex(start),sorted(rows))
    return sorted(rows)

assert stores(0x4fadd66,0x4fadd99)==[(0,1,'0x17'),(1,16,'xmm0'),(17,16,'xmm1'),(33,16,'xmm0'),(49,16,'xmm1')]
assert stores(0x4fadd99,0x4fadda2)==[(0,1,'0x1a')]
assert stores(0x4fadda2,0x4faddb3)==[(0,1,'0x16'),(8,8,'rdi'),(16,8,'rcx')]
assert stores(0x4fadf73,0x4fadfbd)==[(16*i,16,'xmm'+str(i)) for i in range(4)]+[(64,8,'rax')]
print('header exits verified',len(ops),'instructions decoded')
