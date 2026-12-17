from pathlib import Path
import hashlib, sys, json
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,ops,digest,v
inspect(0x51354a0,[])
inspect(0x5960390,None)
for pc,s in {
    0x5960405:'neg rax',0x5960408:'jno 0x59604c0',
    0x596041a:'setne al',0x596041f:'mov rdi, qword ptr [r14 + 0x80]',
    0x596042a:'mov dl, al',0x596042c:'xor eax, eax',
    0x5960532:'mov qword ptr [rsp + 0x78], 0',
    0x596053b:'mov qword ptr [rsp + 0x80], rcx',
    0x5960543:'mov qword ptr [rsp + 0x88], rsi',
    0x5960598:'call 0x51354a0',0x59606c3:'call 0x51354a0',
    0x59606d3:'cmovbe r13, rax',0x5960722:'mov rdi, rsp',
    0x51354a8:'je 0x51354e3',0x51354ad:'mov qword ptr [rdi + 0x40], rax',
    0x5135510:'mov rdx, qword ptr [rdx + 0x458]',
    0x51355a0:'mov rcx, qword ptr [rdx + 0x370]',
    0x51355b3:'movzx eax, word ptr [rdx + 0x454]',
    0x51355bd:'cmp ax, word ptr [rcx + 0x456]',
    0x51355cf:'add rdx, 0x460',0x5135612:'lea rsi, [rax + 1]',
    0x5135679:'add rax, 0x378',0x513567f:'shl rdx, 4',
    0x5135686:'mov qword ptr [rdi + 8], r8',
    0x513568a:'mov qword ptr [rdi + 0x10], 0',
    0x5135692:'mov qword ptr [rdi + 0x18], rsi',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==s,(hex(pc),i.op_str)
for pc in (0x51354a0,0x5960390):
    print(json.dumps(dict(target=digest,va=hex(pc),size=v.fde(pc)[1]-pc,source=hashlib.sha256(Path('src/node115-certificate-caller/src/timeout_verify.rs').read_bytes()).hexdigest(),comparison='tree exhaustion semantics only',compiled=None)))
