"""Static operand checks and unsigned flag equations for #115."""
import sys
from pathlib import Path
from itertools import product
import capstone as cs
here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0,str(here.parent/'grouped-flat'))
from check import elf, records, compare, src

a,b = 0x2b91f90,0x2b92582
records([(a,b),(0x2370ff0,0x23714de)],[],
        [(0x2b920bf,0x2b92148),(0x2b921f4,0x2b9227f),(0x2371030,0x2371078)])
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
code = {i.address:i for i in md.disasm(elf[a-4096:b-4096],a)}
assert sum(i.size for i in code.values())==b-a
print('capstone',cs.__version__,len(code))
assert [i.op_str.split(', ')[1] for pc,i in code.items() if 0x2b921f4<=pc<0x2b92240]==[
    'r8','rdi','rax','rdx','rcx','0','rax','rdx','rsi']
for pc,line in {
    0x2b920c6:'neg rcx',0x2b920c9:'jno 0x2b920ef',0x2b920d7:'setne dil',
    0x2b92101:'cmovae rsi, rax',0x2b92114:'ja 0x2b92126',
    0x2b9212a:'lea rcx, [rcx + rcx*8]',0x2b9212e:'lea rdi, [rdx + rcx*8]',
    0x2b92142:'mov r8d, 2',0x2b9227a:'call 0x2370ff0'}.items():
    assert code[pc].mnemonic+' '+code[pc].op_str==line

M=2**64
def expected(rax,ptr,index,count):
    if rax and (-rax)%M==rax:
        flag=int(bool(ptr))
        return [flag,0,ptr,index,flag,0,ptr,index,count*flag]
    if count:
        rcx=index-(rax if index>=rax else 0)
        rdi=(rax-rcx)%M
        rsi=(count-rdi)%M
        if count<=rdi:
            rax=(count+rcx)%M
            rsi=0
    else:
        rcx=rax=rsi=0
    def lea(x):
        return (ptr+8*(x+x*8))%M
    return [2,lea(rcx),lea(rax),ptr,lea(rsi),0,lea(rax),ptr,rsi]

inputs,outputs=[],[]
for cap in [0,1,2,5,8,13,2**63-1,2**63,2**63+1,M-1]:
    edges=sorted({0,1,2,4,7,8,9,11,13,26,M-1,cap,(cap-1)%M,(cap+1)%M})
    for ptr,i,n in product([0,8,4096,M-32],edges,edges):
        inputs.append(f'{cap} {ptr} {i} {n}\n')
        outputs.append(str(expected(cap,ptr,i,n)))
for case in [(8,4096,15,3),(8,4096,7,1),(8,4096,7,0),(2**63,4096,2,19),(2**63,0,99,19)]:
    print(case,expected(*case))
compare(here,src/'position_input.rs',{},inputs,outputs,[
    ('capacity == 1 << 63','capacity >= 1 << 63'),
    ('base == 0','false'),('start >= capacity','start > capacity'),
    ('len == 0','false'),('wrapping_mul(72)','wrapping_mul(64)'),
    ('address(tail)','address(first)'),('tag, 0, base, start, remaining','0, 0, base, start, remaining')])
