from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,ops,v,md
for start in [0x4fae100,0x595fd20,0x595f880,0x595bc40]:
    lo,hi=v.fde(start)
    print('FDE',hex(lo),hex(hi))
    for i in md.disasm(v.read(lo,hi-lo),lo):
        ops[i.address]=i
    assert i.address+i.size==hi
for pc,op in {
 0x4fae131:'lea rsi, [r14 + 0x178]',
 0x4fae13d:'mov rdx, r13',
 0x4fae140:'call 0x595fd20',
 0x4fae14a:'jne 0x4fae1ae',
 0x595fd34:'mov rcx, qword ptr [rsi + 0x20]',
 0x595fd38:'mov rax, qword ptr [rsi + 0x28]',
 0x595fd3c:'mov rdi, qword ptr [rdx + 0x50]',
 0x595fd40:'mov r8, qword ptr [rdx + 0x58]',
 0x595fd55:'mov rdi, qword ptr [rsi + 0x30]',
 0x595fe81:'mov rcx, qword ptr [rsi + 0x38]',
 0x595fe85:'mov r8, qword ptr [rsi + 0x40]',
 0x595fe38:'movdqu xmm0, xmmword ptr [rsi + 0x48]',
 0x595fe3d:'movdqu xmm1, xmmword ptr [rsi + 0x58]',
 0x595ffdb:'ud2',
 0x595bc54:'mov r15, rdi',
 0x595bc67:'movq xmm0, qword ptr [r15 + 0x88]',
}.items():
    i=ops[pc]
    assert (i.mnemonic+' '+i.op_str).rstrip()==op
assert ops[0x595f903].disp+0x595f909==0x64e8780
for pc,i in sorted(ops.items()):
    if any(a<=pc<b for a,b in [(0x4fae11d,0x4fae14c),(0x4fae1ae,0x4fae1e0),
        (0x595fd34,0x595fdbe),(0x595fe2c,0x595fec1),(0x595ff78,0x595ffdd),
        (0x595f891,0x595f911),(0x595bc40,0x595bc70)]):
        print(hex(pc),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())
