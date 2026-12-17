import sys, json, hashlib
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect, v, digest, ops
inspect(0x59d6b80,[0x57e8d40,0x51d28d0,0x595fd20,0x5960390,0x595fd20,0x5246b60,0x5246b60,0x63f0a50])
inspect(0x51d28d0,None)
for pc,code in {
 0x59d6bcb:'cmovne rdx, rax',0x59d6c12:'mov r14, qword ptr [rax + 0x40]',
 0x59d6ea8:'movdqu xmmword ptr [rbx + 0x15], xmm0',
 0x59d6f08:'cmp r14, 0x64',0x59d6f0c:'jbe 0x59d6f17',
 0x59d6f68:'movdqa xmmword ptr [rsp + 0x10], xmm0',
 0x59d6fb4:'mov rdi, rbx',0x59d6ff1:'jbe 0x59d7078',0x59d6ffe:'jae 0x59d7078',
 0x59d7000:'lea rdi, [rsp + 0x10]',0x59d7021:'lea rdi, [rsp + 0x10]',
 0x59d703d:'mov byte ptr [rbx], 0x2e',0x59d7047:'mov qword ptr [rbx + 0x40], rax',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==code
assert 0x59d6c27+ops[0x59d6c21].disp==0x64e86f0
print(json.dumps(dict(target=digest,va='0x59d6b80',size=1323,source=hashlib.sha256(Path('src/node115-certificate-caller/src/rules.rs').read_bytes()).hexdigest(),comparison='semantic only',cases=13)))
