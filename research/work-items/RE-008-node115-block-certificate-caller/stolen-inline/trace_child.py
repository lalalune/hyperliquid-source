from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect, ops

inspect(0x59e4d50, None)
load = ops[0x59e4e59]
entry = load.address + load.size + load.operands[1].mem.disp
assert entry == 0x5664ce0
inspect(entry, None)
inspect(0x5b37b70, None)
for pc, expected in {
    0x59e4dac:'movaps xmmword ptr [rsp + 0x50], xmm0',
    0x59e4e60:'mov qword ptr [rax + rsi], r12',
    0x59e4e64:'lea r15, [rsp + 0x50]',
    0x59e4e69:'mov qword ptr [rax + rsi + 8], r15',
    0x5664d38:'sub rsi, qword ptr [rcx]',
    0x5664d41:'mov rcx, qword ptr [rdx]',
    0x5664d78:'mov edx, 1',
    0x5664d80:'call 0x5b37b70',
    0x5664e9a:'mov byte ptr [rbx + 0x50], bpl',
    0x5b37ba6:'je 0x5b37bb0',
    0x5b37bbe:'jae 0x5b37d4e',
    0x5b37d4e:'test dl, dl',
    0x5b37d50:'je 0x5b37d72',
    0x5b37d8c:'mov rax, qword ptr [rax + 0x208]',
    0x5b37d96:'shr rcx, 1',
    0x5b37d99:'cmp rcx, rax',
    0x5b37d9c:'cmovbe rcx, rax',
}.items():
    i = ops[pc]
    assert i.mnemonic+' '+i.op_str == expected, hex(pc)
