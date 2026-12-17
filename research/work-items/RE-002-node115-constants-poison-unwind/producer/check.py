"""RE-002 #3909. Static #115 producer and error precedence checks."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys

node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if hashlib.sha256(node.read_bytes()).hexdigest() != digest:
    raise ValueError("wrong node")
print("RE-002 #3909 Linux x86-64 #115", digest)
print(sys.version.split()[0], subprocess.check_output(["objdump", "-v"], text=True).splitlines()[0])

# Ordered instructions at each linked VA. Check contiguous sequences, including
# branch destinations. For RIP operands retain the resolved slot after '#'.
blocks = {
    "1778698": "call @64e2418",
    "1778434": "lea rdi,[rsp+0x18];mov rsi,r14;call @64e09c0;mov r12,[rsp+0x18];mov r15,[rsp+0x20];"
               "mov rax,r12;neg rax;jno 1778483;mov rdi,r15;call 1778770;mov bpl,0x21",
    "5c756c9": "call @64e2310;cmp rax,0xffffffffffffffff;jne 5c756f0;call @64dffc8;movsxd rcx,[rax];"
               "cmp rcx,0x4;je 5c756c0;jmp 5c757d3",
    "5c757d3": "shl rcx,0x20;or rcx,0x2;mov rax,[rbp-0x58];mov [rax+0x10],r12;mov eax,0x1;"
               "mov r12,rcx;mov rdx,r12",
    "5ca4c08": "call 5c75580;mov r12,rax;mov r15,rdx;mov rsi,[rbp-0x38];mov r13,[rbp-0x30];"
               "lea rdi,[rbp-0x1e0];mov rdx,r13;call @64dfca8;cmp [rbp-0x1e0],0x0;je 5ca4c4d;"
               "lea rax,@64c2dd0;test r12b,0x1;cmove r15,rax;mov r12d,0x1;xor r13d,r13d;"
               "mov [rbp-0x30],r13;test r12b,0x1;je 5ca4c7f;mov rsi,[rbp-0x40];mov [rbx+0x8],r15;"
               "movabs rax,0x8000000000000000;mov [rbx],rax",
    "1778778": "mov eax,edi;and eax,0x3;lea ecx,[rax-0x2];cmp ecx,0x2;jb 177878a;test rax,rax;"
               "jne 1778796",
    "17784ae": "call 1775dd0;movzx r13d,[rsp+0x8];movzx ebp,[rsp+0x9];cmp r13b,0x1;jne 1778512;"
               "mov [rsp+0x7],bpl;mov rbp,[rsp+0x10];mov rax,[rbp+0x0];cmp rax,0x1;je 17784f4;"
               "test rax,rax;jne 17784fd;mov rsi,[rbp+0x10];test rsi,rsi;je 17784fd;"
               "mov rdi,[rbp+0x8];xor edx,edx;call @64df4a0;jmp 17784fd;mov rdi,[rbp+0x8];"
               "call 1778770;mov esi,0x28;mov rdi,rbp;xor edx,edx;call @64df4a0",
    "1778525": "movzx eax,bpl;test r13b,r13b;mov ebp,0x21;cmove ebp,eax",
    "1775e19": "call 17771b0;cmp [rbx],0x0;jne 1775e7a",
    "177791f": "lea rdi,[rsp+0x28];mov rsi,r14;call 1773070;cmp [rsp+0x28],0x1;je 1777c43",
    "17730ec": "mov rdi,rsp;call 1777080;movzx eax,[rsp];cmp eax,0x4f;jne 1773175;mov rax,[rsp+0x8];"
               "mov [rbx+0x8],rax;mov al,0x1;mov [rbx],al",
    "1777149": "call 1774100;cmp [rsp+0x10],0x1;je 1777184",
    "1774100": "mov rax,rdi;lea rcx,[rdx-0x2];cmp rcx,0xb;ja 1774946",
    "1774946": "push rbx;lea r8,@6410ce8;mov ecx,0x4f;mov rdi,rsi;mov rsi,rdx;mov rdx,r8;"
               "mov rbx,rax;call 1777fd0;mov rcx,rax;mov rax,rbx;mov [rbx+0x8],rcx;mov cl,0x1;"
               "pop rbx;mov [rax],cl",
    "1777fde": "test rcx,rcx;jne 177800f",
    "1778045": "lea rdi,@4365be;lea rsi,[rsp+0x18];call 1778bd0",
    "1778bd9": "mov rbx,rsi;mov r14,rdi;test bl,0x1;jne 1778bf7;lea rdi,[rsp+0x8];mov rsi,r14;"
               "mov rdx,rbx;call @64df6e8;jmp 1778c33",
    "1778c33": "lea rdi,[rsp+0x8];call @64e14f0",
    "5c542ae": "mov [rsp+0x20],0x0;mov [rsp+0x28],rax;mov [rsp+0x30],r12;mov [rsp+0x38],rbp;"
               "mov [rsp+0x40],r13;mov edi,0x28;call @64df480;test rax,rax;je 5c5460f;"
               "mov rcx,[rsp+0x40];mov [rax+0x20],rcx;movups xmm0,[rsp+0x20];movups xmm1,[rsp+0x30];"
               "movups [rax+0x10],xmm1;movups [rax],xmm0",
    "1777184": "mov rdi,[rsp+0x18];mov rsi,r14;call 1778060;jmp 17770fc",
    "17770fc": "mov rsi,rax;jmp 1777136",
    "1777136": "mov [rbx+0x8],rsi;mov [rbx],0x4f",
    "1778064": "mov rbx,rdi;cmp [rdi+0x18],0x0;jne 177808f;mov rdi,rsi;mov rsi,rbx;call 1776c20;"
               "mov r14,rax;mov esi,0x28;mov rdi,rbx;xor edx,edx;call @64df4a0;mov rbx,r14;mov rax,rbx",
    "1776c24": "mov rbx,rsi;mov rdx,[rdi+0x28];mov rax,[rdi+0x18];mov rsi,[rdi+0x20];mov rdi,rax;"
               "call 5c56920;mov rdi,rbx;mov rsi,rax;add rsp,0x8;pop rbx;pop r14;jmp @64e0b08",
    "5c54805": "mov rax,[rdi+0x10];mov [rsp+0x10],rax;movups xmm0,[rdi];movaps [rsp],xmm0;"
               "mov [rsp+0x18],rsi;mov [rsp+0x20],rdx;mov edi,0x28;call @64df480;test rax,rax;"
               "je 5c5484e;mov rcx,[rsp+0x20];mov [rax+0x20],rcx;movaps xmm0,[rsp];"
               "movaps xmm1,[rsp+0x10];movups [rax+0x10],xmm1;movups [rax],xmm0",
    "1777c43": "mov r12,[rsp+0x30];jmp 1777972",
    "1777972": "mov bpl,0x1;cmp [r14+0x48],0x0;jne 1777bb0;jmp 1777b9c",
    "1777a35": "xor ebp,ebp;cmp al,0x4f;jne 1777a41;call @64e23f8;cmp [r14+0x48],0x0;jne 1777bb0;"
               "jmp 1777b9c",
    "1777b9c": "movzx ecx,[r14+0x49];cmp cl,0xff;je 1777f18;inc cl;mov [r14+0x49],cl;"
               "mov rcx,[r14+0x20];mov rdi,[r14+0x28]",
    "1777bb8": "cmp rdi,rcx;jae 1777bf3",
    "1777bf3": "mov [rsp+0x8],0x3;lea rsi,[rsp+0x8];mov rdi,r14;call 1775ee0;mov r15,rax;"
               "test bpl,bpl;je 1777e62;mov rdi,r15;call 1776cc0;mov esi,0x28;mov rdi,r15;"
               "xor edx,edx;call @64df4a0;mov rdi,r12;mov rsi,r14;call 1778060;mov [rbx+0x8],rax;"
               "mov al,0x1;jmp 1777d26",
    "1777e62": "mov r12,r15;jmp 1777c2d",
    "1777d26": "mov [rbx],al",
    "1775f18": "jmp @64e0b08",
}

def check(start, rows):
    expected = blocks[start].split(";")
    actual = [op for _, op in rows[:len(expected)]]
    if actual != expected:
        raise ValueError((start, actual, expected))


for start in blocks:
    asm = subprocess.check_output([
        "objdump", "-d", "-Mintel", "-w", "--start-address=0x" + start,
        "--stop-address=" + hex(int(start, 16) + 128), node], text=True)
    rows = []
    for line in asm.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        op = " ".join(parts[2].split(" <")[0].split())
        op = re.sub(r"\w+ PTR ", "", op)
        op = re.sub(r"\[rip[^]]+\] # ", "@", op)
        rows.append((parts[1].replace(" ", ""), op))
    check(start, rows)
    n = len(blocks[start].split(";"))
    print(start, "".join(raw for raw, _ in rows[:n]))
    for original, wrong in [("je 1777e62", "jne 1777e62"),
                            ("cmove r15,rax", "cmovne r15,rax"),
                            ("mov [rsp+0x20],0x0", "mov [rsp+0x20],0x1")]:
        if original in blocks[start].split(";"):
            try:
                check(start, [(raw, wrong if op == original else op) for raw, op in rows])
            except ValueError:
                print("REJECT", start, wrong)
            else:
                raise ValueError("mutation accepted")
    try:
        check(start, rows[1:])
    except ValueError:
        continue
    raise ValueError("shifted start accepted " + start)
print("PASS blocks and rejected one-instruction shifts", len(blocks))

relocs = subprocess.check_output(["readelf", "-Wr", node], text=True).splitlines()
for slot, target in {
    "64e2418": "17783e0", "64e09c0": "5ca4940", "64dfca8": "16815e0",
    "64c2dd0": "948e3b", "64df6e8": "141e3a0", "64e14f0": "5c53f00",
    "64e0b08": "5c54800", "64df480": "6355830", "64df4a0": "635de30",
    "64e2310": "read@GLIBC_2.2.5", "64dffc8": "__errno_location@GLIBC_2.2.5",
}.items():
    row, = [r.split() for r in relocs if r.startswith(slot.zfill(16) + " ")]
    if "@" in target:
        if row[2] != "R_X86_64_GLOB_DAT" or row[4] != target:
            raise ValueError(row)
    elif row[2:] != ["R_X86_64_RELATIVE", target]:
        raise ValueError(row)
    print("PASS", slot, target)

with node.open("rb") as f:
    # .rodata VA == file offset on this digest.
    for va, data in [(0x4365be, b"\x11unknown variant `"),
                     (0x948e3b, b"stream did not contain valid UTF-8")]:
        f.seek(va)
        if f.read(len(data)) != data:
            raise ValueError(hex(va))
        print("PASS", hex(va), data)
