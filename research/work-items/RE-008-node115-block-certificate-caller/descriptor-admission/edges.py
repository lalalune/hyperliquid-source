from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,v,ops
inspect(0x4fadcc0,[0x57e8970,0x57e8d40,0x4fae100])
inspect(0x4fae100,None)
assert v.fde(0x4fadcc0)==(0x4fadcc0,0x4fae0fb)
assert v.fde(0x4fae100)==(0x4fae100,0x4fae2e6)
for pc,expected in {
 0x4fadd2d:'mov r13, qword ptr [rdx + 8]',
 0x4faddbf:'lea rdi, [rsp + 0x160]',
 0x4faddcc:'mov rdx, r13',
 0x4faddcf:'call 0x57e8970',
 0x4fadde7:'mov qword ptr [rsp + 0x30], r13',
 0x4fadfd2:'mov rbx, qword ptr [rsp + 0x30]',
 0x4fae0ee:'mov r8, rbx',
 0x4fae0f1:'call 0x4fae100',
 0x4fae10e:'mov r13, r8',
 0x4fae11d:'lea rdi, [rsp + 0x10]',
 0x4fae122:'mov rdx, r8',
 0x4fae125:'call 0x57e8970',
 0x4fae12f:'jne 0x4fae1ae',
 0x4fae131:'lea rsi, [r14 + 0x178]',
 0x4fae138:'lea rdi, [rsp + 0x10]',
 0x4fae13d:'mov rdx, r13',
 0x4fae140:'call 0x595fd20',
 0x4fae14a:'jne 0x4fae1ae',
 0x4fae1b3:'mov qword ptr [rbx + 0x40], rax',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==expected,(hex(pc),i.op_str)
print('19 descriptor, result and call operands checked')
