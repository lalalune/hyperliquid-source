import hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'timeout-size'))
from trace import inspect,v,digest,ops
inspect(0x5960390,[0x4dffc40,0x51354a0,0x51354a0,0x595fd20,0x4da8e80,0x564b510,0x5242510,0x51dc470,0x5242510,0x63f0a50])
inspect(0x4dffc40,None)
for pc,op in {
0x59603aa:'mov rdx, qword ptr [rsi + 0x40]',
0x59603c7:'lea r15, [r14 + 0x68]',
0x4e00040:'mov byte ptr [rbx], 0x2c',
0x59604df:'sub rdi, rax',
0x5960513:'mov r8d, 2',
0x596054b:'mov qword ptr [rsp + 0x90], rdi',
0x59605d5:'mov qword ptr [rsp + 0x40], rax',
0x596061d:'mov rcx, qword ptr [rcx + 0x18]',
0x5960624:'cmovbe r13, rcx',
0x5960630:'movups xmm0, xmmword ptr [r15 + 0x10]',
0x5960635:'movups xmmword ptr [r15], xmm0',
0x5960639:'mov qword ptr [rsp + 0x18], rcx',
0x596063e:'mov qword ptr [rsp + 0x20], rax',
0x5960650:'je 0x59606ef',
0x59606ef:'cmp qword ptr [r14 + 0x30], r13',
0x5960700:'jae 0x59607b1',
0x5960722:'mov rdi, rsp',
0x5960725:'mov rsi, r14',
0x5960782:'mov rdi, rbx',
0x596079c:'mov byte ptr [rbx], 8',
0x59607b1:'mov byte ptr [rbx], 0xb',
0x596080a:'mov qword ptr [rbx + 0x40], rax',
}.items():
    i=ops[pc]
    assert i.mnemonic+' '+i.op_str==op,(hex(pc),i.op_str)
assert 0x59603ba+ops[0x59603b4].disp==0x64e64b0
assert 0x596071a+ops[0x5960714].disp==0x64e8780
print(json.dumps(dict(target=digest,va='0x5960390',size=1304,source=hashlib.sha256(Path('src/node115-certificate-caller/src/timeout_verify.rs').read_bytes()).hexdigest(),comparison='ring semantics only',cases=33)))
