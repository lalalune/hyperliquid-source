import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,ops
for pc in [0x5960390,0x4da8e80,0x564b510,0x5aac2c0,0x59defb0,0x5447ff0,0x5b37b70,0x564c120]:
    inspect(pc,None)
for pc,expected in {
    0x596071a:'lea r15, [r14 + 0x68]',0x5960750:'call 0x4da8e80',
    0x5960785:'call 0x564b510',0x4da8eb7:'cmovae rdx, rax',
    0x4da8eca:'ja 0x4da8edc',0x4da8ee0:'imul rsi, rcx, 0x68',
    0x564b5b5:'call 0x5aac2c0',0x5aac312:'movups xmmword ptr [rsp], xmm1',
    0x5aac316:'movups xmmword ptr [rsp + 0x38], xmm0',
    0x5aac35d:'call 0x59defb0',0x59df13b:'mov rbp, qword ptr [r13 + 0x38]',
    0x59df1c5:'call 0x5b37b70',0x59df2af:'je 0x59df3b5',
    0x59df3dd:'call 0x5447ff0',0x544807c:'call 0x5b37b70',
    0x59df432:'movups xmmword ptr [rcx + 0x48], xmm0',
    0x564c3a2:'mov byte ptr [r15], 1',0x5b37ba8:'mov byte ptr [rbx], 0x2e',
    0x5aac563:'cmove rcx, rdx',0x5aac5af:'mov byte ptr [rbx], 0x2e'
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==expected,(hex(pc),i.op_str)
assert len({pc+ops[pc].size+ops[pc].disp for pc in [0x59df0ad,0x59df2a2]})==1
