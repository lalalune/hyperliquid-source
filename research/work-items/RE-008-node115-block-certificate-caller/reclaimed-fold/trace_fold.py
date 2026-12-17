import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,ops
for pc in [0x5b37b70,0x59ee480,0x59e4d50,0x54468a0]:
    inspect(pc,None)
for pc,expected in {
    0x5b37bb8:'shr rsi, 1',0x5b37ca0:'call 0x564c120',
    0x5b37d75:'je 0x5b37bc4',0x5b37d7b:'shr rcx, 1',
    0x5b37db3:'sub r15, rsi',0x5b37dbc:'imul rax, rsi, 0x68',
    0x5b37df1:'mov qword ptr [rsp + 0x18], rax',
    0x5b37e21:'mov qword ptr [rsp + 0x60], r9',
    0x5b37e5e:'call 0x59ee480',0x59ee4d3:'call 0x59e4d50',
    0x59e4ee3:'mov r9, qword ptr [r13 + 0x60]',
    0x59e4f1a:'mov rcx, qword ptr [rdx]',0x59e4f31:'xor edx, edx',
    0x59e4f36:'call 0x5b37b70',0x59e5007:'je 0x59e510c',
    0x59e5132:'xor edx, edx',0x59e5134:'call 0x54468a0',
    0x54468bf:'sub rsi, qword ptr [rcx]',
    0x54468cf:'mov r9, qword ptr [r14 + 0x18]',
    0x54468db:'mov rcx, qword ptr [rax]',0x5446907:'call 0x5b37b70',
    0x59e5189:'movups xmmword ptr [rcx + 0x48], xmm0',
    0x5b3806a:'cmovne rdx, r14',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==expected,(hex(pc),i.op_str)
