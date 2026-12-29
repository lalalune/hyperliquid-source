"""MIT. Static #115 entry and reply comparison. Run from checkout root."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from collections import Counter
here = Path(__file__).resolve().parent
base = here.parent/'address-index/replay.py'
assert sha256(base.read_bytes()).hexdigest()=='b7a08ab4d656cf428f85226736272836ed33eeb9cbaef58e70cdad0c23793d77'
a = run_path(str(base))
body = (0x3cc9c90,0x3cca3a2)
r = a["verify"]([body,(0x3c193d0,0x3c1a24b)], [body,(0x3c1961a,0x3c19707)], {
    0x3cc9caf: "mov rax, qword ptr [rsi + 0x18]",
    0x3cc9cb6: "neg rcx",
    0x3cc9cb9: "seto cl",
    0x3cc9cbc: "cmp rax, 0x20",
    0x3cc9cc0: "setb dl",
    0x3cc9cc8: "jne 0x3cc9e56",
    0x3cc9d53: "call 0x3dd33c0",
    0x3cc9e39: "mov qword ptr [r15], rbx",
    0x3cc9e56: "movabs r13, 0x8000000000000000",
    0x3cc9e63: "je 0x3cca12d",
    0x3cc9e6f: "call 0x4556ea0",
    0x3cc9e77: "je 0x3cc9f38",
    0x3cc9e7d: "cmp qword ptr [r15 + 0x18], 0x3f",
    0x3cc9e82: "jbe 0x3cc9f38",
    0x3cc9ebf: "call 0x38825b0",
    0x3cca118: "mov qword ptr [r15], r13",
    0x3cca142: "mov r12, qword ptr [rbp + 8]",
    0x3cca146: "mov r13, qword ptr [rbp + 0x10]",
    0x3cca14a: "mov rcx, qword ptr [r15 + 8]",
    0x3cca157: "mov rax, qword ptr [r15 + 0x10]",
    0x3cca160: "lea rax, [rcx + 8]",
    0x3cca169: "movzx ecx, word ptr [rcx + 0x1ee]",
    0x3cca195: "lea r14, [rax + 0x18]",
    0x3cca199: "mov rsi, qword ptr [rax + 8]",
    0x3cca19d: "mov rdx, qword ptr [rax + 0x10]",
    0x3cca1a4: "sub rbp, rdx",
    0x3cca1a7: "cmovb rdx, r13",
    0x3cca1ae: "call qword ptr [rip + 0x281599c]",
    0x3cca1b8: "cmovne rbp, rax",
    0x3cca1d4: "je 0x3cca190",
    0x3cca1db: "je 0x3cca203",
    0x3cca1f0: "jb 0x3cca2d1",
    0x3cca1f6: "mov rcx, qword ptr [rcx + r15*8 + 0x1f0]",
    0x3cca1fe: "jmp 0x3cca160",
    0x3cca220: "movabs rcx, 0x8000000000000000",
    0x3cca234: "jmp 0x3cca25e",
    0x3cca273: "inc rcx",
    0x3cca276: "mov qword ptr [rax], rcx",
    0x3cca2e9: "je 0x3cca253",
    0x3cca2f4: "mov qword ptr [rcx], rdx",
    0x3c1961a: "cmp rbx, 0xf4240",
    0x3c19623: "mov word ptr [rbp], 0xa9",
    0x3c19674: "mov word ptr [rbp], 0xa8",
    0x3c196b6: "add rsi, 0x118",
    0x3c196ec: "call 0x3cc9c90",
    0x3c196f1: "lea rax, [r13 + 1]",
    0x3c196fa: "jne 0x3c19707",
    0x3c196fc: "mov word ptr [rbp], 0xa7",
})
def imm(addr):
    return r[addr].operands[-1].imm
expected = []
i = r[0x3cca1ae]
assert i.address+i.size+i.operands[0].mem.disp == 0x64dfb50
keys = [f'{j:02}{suffix}'.encode() for j in range(48) for suffix in ('','\0','é','🙂')]
assert keys == sorted(keys)
def compare(q,k):
    n = min(len(q),len(k))
    return (q[:n]>k[:n])-(q[:n]<k[:n]) or len(q)-len(k)
for tree,n in ([(True,b+(b+1)*w) for b in range(1,12) for w in range(5,12)]
               +[(True,32),(False,63),(False,64)]):
    for q in keys[:n+1]+[b'','漢'.encode()]+[f'{j:02}\0a'.encode() for j in range(n//4+1)]:
        order = next((c for k in keys[:n] if (c:=compare(q,k))<=0),1)
        hit = order==0
        stays = n>=imm(0x3cc9cbc) if tree else not hit and n>imm(0x3cc9e7d)
        expected.append(f'{"Tree" if stays else "Deque"} {str(hit).lower()} 15 {imm(0x3c19623)} 15 {imm(0x3c19674)} {15 if hit else 14} {imm(0x3c196fc) if hit else 0}')
actual = a['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
lines = actual.splitlines()
assert len(lines)==len(expected)
for i,(got,want) in enumerate(zip(lines,expected)):
    assert got==want,(i,got,want)
print('matches',len(lines),dict(Counter(lines)))
print('result sha256',sha256(actual.encode()).hexdigest())
