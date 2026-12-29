"""MIT. Static #115 entry and reply comparison. Run from checkout root."""
from pathlib import Path
from runpy import run_path
from hashlib import sha256
from collections import Counter
here = Path(__file__).resolve().parent
base = here.parent/'address-index/replay.py'
assert sha256(base.read_bytes()).hexdigest()=='b7a08ab4d656cf428f85226736272836ed33eeb9cbaef58e70cdad0c23793d77'
a = run_path(str(base))
body = (0x3ccb770,0x3ccbba4)
r = a["verify"]([body,(0x3c193d0,0x3c1a24b)], [body,(0x3c19653,0x3c1967f)], {
    0x3ccb790: "mov rax, qword ptr [rsi + 0x18]",
    0x3ccb797: "neg rcx",
    0x3ccb79a: "seto cl",
    0x3ccb79d: "cmp rax, 0x20",
    0x3ccb7a1: "setb dl",
    0x3ccb7a9: "jne 0x3ccb8ad",
    0x3ccb82b: "call 0x3dacee0",
    0x3ccb89a: "mov qword ptr [r15], rbp",
    0x3ccb8a1: "mov qword ptr [r15 + 0x10], 0",
    0x3ccb8ad: "movabs r12, 0x8000000000000000",
    0x3ccb8ba: "je 0x3ccba15",
    0x3ccb8c8: "call 0x4556550",
    0x3ccb8d0: "je 0x3ccb965",
    0x3ccb8d6: "cmp qword ptr [r15 + 0x18], 0x3f",
    0x3ccb8db: "jbe 0x3ccb965",
    0x3ccb9fc: "mov qword ptr [r15], r12",
    0x3ccba19: "mov r13, qword ptr [r15 + 8]",
    0x3ccba2b: "mov r15, qword ptr [r15 + 0x10]",
    0x3ccba2f: "mov r12, qword ptr [rip + 0x281411a]",
    0x3ccba36: "movzx eax, word ptr [r13 + 0x456]",
    0x3ccba58: "mov r14d, 0x378",
    0x3ccba70: "mov edx, 0x14",
    0x3ccba7a: "call r12",
    0x3ccba8d: "add r14, 0x14",
    0x3ccba93: "je 0x3ccba60",
    0x3ccba9c: "jmp 0x3ccbabc",
    0x3ccbaa9: "jb 0x3ccbb41",
    0x3ccbaaf: "mov r13, qword ptr [r13 + rbp*8 + 0x458]",
    0x3ccbab7: "jmp 0x3ccba36",
    0x3ccbad5: "mov eax, 1",
    0x3ccbb2a: "xor eax, eax",
    0x3ccbb2c: "mov qword ptr [rcx], rax",
    0x3c19653: "lea rsi, [rax + 0xf8]",
    0x3c19665: "call 0x3ccb770",
    0x3c19672: "je 0x3c1967f",
    0x3c19674: "mov word ptr [rbp], 0xa8",
})
def imm(addr):
    return r[addr].operands[-1].imm
expected = []
i = r[0x3ccba2f]
assert i.address+i.size+i.operands[-1].mem.disp == 0x64dfb50
assert imm(0x3ccba58)+11*imm(0x3ccba70)+2 == r[0x3ccba36].operands[-1].mem.disp
# Flatten the generated odd-numbered BE suffix keys independently of node packing.
for tree,n in ([(True,b+(b+1)*w) for b in range(1,12) for w in range(5,12)]
               +[(False,n) for n in (31,32,63,64,65)]):
    for q in range(2*n+1):
        hit = q in range(1,2*n,2)
        stays = n>=imm(0x3ccb79d) if tree else not hit and n>imm(0x3ccb8d6)
        expected.append(f'{"Tree" if stays else "Deque"} {str(hit).lower()} {15 if hit else 14} {imm(0x3c19674) if hit else 0}')
actual = a['common']['run_probe']((here/'probe.rs').read_text(encoding="utf-8"))
lines = actual.splitlines()
assert len(lines)==len(expected)
for i,(got,want) in enumerate(zip(lines,expected)):
    assert got==want,(i,got,want)
print('matches',len(lines),dict(Counter(lines)))
print('result sha256',sha256(actual.encode()).hexdigest())
