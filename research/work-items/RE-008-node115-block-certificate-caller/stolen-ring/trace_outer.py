from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect, ops

inspect(0x59defb0, None)
targets = {pc + ops[pc].size + ops[pc].disp for pc in (0x59df0ad,0x59df2a2)}
assert targets == {0x5663bf0}
inspect(targets.pop(), None)
for pc, expected in {
    0x59deffd:'movups xmm0, xmmword ptr [rsi]',
    0x59df008:'movaps xmmword ptr [rsp + 0x50], xmm0',
    0x59df0b4:'mov qword ptr [rax + rsi], rdx',
    0x59df0b8:'lea rbx, [rsp + 0x50]',
    0x59df0bd:'mov qword ptr [rax + rsi + 8], rbx',
    0x59df13b:'mov rbp, qword ptr [r13 + 0x38]',
    0x59df1c5:'call 0x5b37b70',
    0x5663c01:'mov r15, qword ptr [rdi]',
    0x5663c04:'mov r14, qword ptr [rdi + 8]',
    0x5663c51:'mov rcx, qword ptr [rax + 0x208]',
    0x5663c5a:'cmp r14, -1',
    0x5663c64:'cmova rcx, rax',
    0x5663c91:'mov r8d, 1',
    0x5663c97:'mov rsi, r14',
    0x5663c9a:'xor edx, edx',
    0x5663c9c:'mov r9, r15',
    0x5663ca2:'call 0x5b37b70',
    0x5663da8:'mov byte ptr [rbx + 0x38], bpl',
    0x5663e1d:'xchg qword ptr [rbx + 0x88], rax',
    0x59df2dd:'cmp rax, 3',
    0x59df2e7:'movzx eax, byte ptr [rsp + 0x88]',
    0x59df3a4:'mov byte ptr [r8 + 0x48], al',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==expected, hex(pc)
