"""RE-009 #11359. Offline, selected ELF paths only. No target execution."""
import contextlib
import io
import csv
import hashlib
import itertools
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ELF = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOTS = HERE.parent / "RE-009-node115-complete-compact-roots/slots.tsv"
FIELDS = (23, 38, 46, 50, 55)
OUT = (0x278c, 0x278d, 0x278e, 0x278f, 0x2750)
NAMES = ("spot_disabled", "evm_enabled", "hip3_no_cross", "dex_abstraction_enabled", "pmn")
if not __debug__:
    raise SystemExit("Run without -O")
f = ELF.open("rb")
assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
raw = {}
ins = {}
frames = []


def read(off, n):
    f.seek(off)
    b = f.read(n)
    assert len(b) == n
    return b


def data(a, n, label):
    b = read(a, n)  # .rodata, .rela.dyn, .eh_frame{,_hdr} have VA == file offset
    raw[a] = (a, b.hex(), label)
    return b


# Header encoding 01 1b 03 3b, signed data-relative pairs, PC-relative sdata4 FDE.
H = 0xb9ea40
assert data(H, 12, "unwind header").hex() == "011b033b9484100091100200"
for start, index in [(0x14b7aa0,1046), (0x1850600,9249), (0x18be120,10537),
                     (0x199ce60,10804), (0x1b44f30,11213), (0x26a3610,26560),
                     (0x2cc1120,39025), (0x2fd7260,44415), (0x3046740,45667),
                     (0x32caf70,46337), (0x347f020,47588), (0x3482410,47606),
                     (0x3c13610,66635), (0x3c2e860,66765)]:
    a, b = struct.unpack("<ii", data(H+12+index*8, 8, "unwind pair"))
    fd = H+b
    _, delta, rel, size = struct.unpack("<IIiI", data(fd, 16, "FDE prefix"))
    cie = fd+4-delta
    assert cie in (0xca6ed8, 0x103d604)
    assert data(cie, 17 if cie == 0xca6ed8 else 25, "CIE prefix")[-1] == 0x1b
    assert start == H+a == fd+8+rel and 0x1419300 <= start < start+size <= 0x63f0a00
    body = read(start-0x1000, size)
    frames.append((hex(start), hex(start+size), hex(fd), hashlib.sha256(body).hexdigest()))
    for va, n, op, args in md.disasm_lite(body, start):
        ins[va] = (va+n, (op+" "+args).strip())
    assert va+n == start+size

slots = {0x64e2590:0x3482410, 0x64dfeb0:0x14b7aa0, 0x64e27b0:0x347f020,
         0x64e73a0:0x3c13610, 0x64e9630:0x3c2e860, 0x64df508:0}
for i, (va, info, add) in enumerate(struct.iter_unpack("<QQq", read(0x6be8, 0x163cc8))):
    if va in slots:
        assert slots.pop(va) == add and info == (8 if add else 0x700000006)
        data(0x6be8+i*24, 24, f"RELA {va:#x} -> {add:#x} info={info:#x}")
assert not slots
sym, = struct.unpack("<I", data(0x340+7*24, 4, "dynsym[7].st_name"))
assert data(0x3af0+sym, 7, "memcpy import") == b"memcpy\0"


def at(a):
    end, s = ins[a]
    raw[a] = (a-0x1000, read(a-0x1000, end-a).hex(), s)
    if "[rip " in s:
        m = re.search(r"\[rip ([+-]) (0x\w+)\]", s)
        s = s[:m.start()] + "@" + hex(end+int("".join(m.groups()), 16))
    return s.replace(" ptr ", " ").replace(", ", ",").replace(" + ", "+")


def seq(a, *expected):
    for e in expected:
        assert at(a) == e, (hex(a), at(a), e)
        a = ins[a][0]
    return a


def dest(a, op):
    s = at(a)
    assert s.startswith(op+" 0x"), (hex(a), s)
    return int(s.split()[1], 16)


def cell(table, k):
    d, = struct.unpack("<i", data(table+4*k, 4, f"rel32 {table:#x}[{k}]"))
    assert table+d in ins
    return table+d


def diagnostic(a, name, duplicate, helper):
    literal = int(at(a).split("@")[1], 16)
    assert data(literal, len(name), name) == name.encode()
    template = 0x43351a if duplicate else 0x4325c4
    text = b"duplicate field " if duplicate else b"missing field "
    assert data(template, len(text)+1, "format prefix")[1:] == text
    block = []
    while not ins[a][1].startswith("call "):
        assert len(block) < 85 and not ins[a][1].startswith("j")
        block.append(a)
        a = ins[a][0]
    assert at(block[2]).endswith(","+ (hex(len(name)) if len(name)>9 else str(len(name))))
    assert any(at(x) == f"lea rsi,@{template:#x}" for x in block if "rip" in ins[x][1])
    seq(a, f"call {helper:#x}")
    return ins[a][0]


# Follow only the explicitly selected forward success edges. Check that each
# definition can reach its use without a direct overwrite of the selected slot.
def route(start, end, protected):
    path = {}
    for a in reversed([v for v in ins if start <= v < end]):
        nxt, s = ins[a]
        choices = [] if s.startswith(("jmp ", "ret")) else [nxt]
        if re.match(r"j\w+ 0x", s):
            choices.insert(0, int(s.split()[1], 16))
        for t in choices:
            if t == end or t in path:
                path[a] = t
                break
    a = start
    while a != end:
        s = ins[a][1].replace(" + ", "+")
        assert not re.match(r"(?:mov\w*|xor|and|or|add|sub|pop|cmov\w*) ("+protected+r"),", s), (hex(a),s)
        if s.startswith("j"):
            at(a)
        a = path[a]


def reader(alt):
    if alt:
        base, reg, table, loop, final = 0x2fd7444, "r15", 0x655820, 0x2fd77e0, 0x2fda834
        init, flags, temp, word, present = 0x2fd73fe, (0xaf,0xae,0xb9,0xba), 0xb38, 0x2a0, 0x90
        required, defaults = (0x2fe2947,0x2fe3819), (0x2fe3f40,0x2fe404a)
        save, load, emit, err = 0x2fdac85,0x2fe4e66,0x2fe4ed4,0x3046740
        seq(0x2fd72cb, "mov rbx,rdi")
    else:
        base, reg, table, loop, final = 0x18507e4, "r14", 0x4ac778, 0x1850b70, 0x1853c18
        init, flags, temp, word, present = 0x185079e, (0x8f,0x8e,0xa1,0xa2), 0xbf8, 0x140, 0x58
        required, defaults = (0x185b940,0x185c799), (0x185cea0,0x185cfab)
        save, load, emit, err = 0x1853d48,0x185dd80,0x185ddeb,0x18be120
        seq(0x185066b, "mov rbx,rdi")
    seq(init, *(f"mov byte [rsp+{x:#x}],2" for x in flags))
    seq(0x2fd7582 if alt else 0x185092c, f"mov qword [rsp+{present:#x}],0",f"jmp {loop+13:#x}")
    seq(base, f"lea {reg},@{table:#x}")
    seq(loop,"mov eax,dword [r12+8]","test eax,eax",f"je {final:#x}", "dec eax","mov dword [r12+8],eax","mov r13,qword [r12]")
    seq(loop+0x18, "movzx eax,byte [r13+0x20]","movzx edx,byte [r13+0x21]",
        "mov byte [r13+0x20],1","cmp al,1",f"jne {loop+0x90:#x}",
        "mov rcx,qword [r13+0x18]","test rcx,rcx")
    seq(loop+0x38,"mov rdx,qword [r13+0x10]","dec rcx","movzx eax,byte [rdx]",
        "inc rdx","mov qword [r13+0x10],rdx","mov qword [r13+0x18],rcx","test al,al",f"js {loop+0x55:#x}")
    seq(loop+0x51,"xor esi,esi",f"jmp {loop+0xa7:#x}")
    buf = 0x2ef0 if alt else 0x2cc0
    branch = seq(loop+0xa7,"movzx edx,sil","movzx ecx,al",f"lea rdi,[rsp+{buf:#x}]","mov rsi,r13",
                 "call qword @0x64e27b0",f"movzx ecx,byte [rsp+{buf:#x}]","cmp cl,9")
    dest(branch, "jne")
    seq(ins[branch][0],f"movzx eax,byte [rsp+{buf+1:#x}]",f"movsxd rax,dword [{reg}+rax*4]",f"add rax,{reg}","jmp rax")
    seq(err+0x7d, "mov byte [rbx],6")
    for j, (k, name, offset) in enumerate(zip(FIELDS,NAMES,flags+(present,))):
        arm = cell(table,k)
        guard = seq(arm, f"cmp byte [rsp+{offset:#x}],2" if j<4 else f"cmp qword [rsp+{offset:#x}],1")
        dup = dest(guard, "jne" if j<4 else "je")
        diagnostic(dup, name, True, err)
        br = seq(ins[guard][0],"movzx ecx,byte [r13+0x20]","movzx eax,byte [r13+0x21]","mov byte [r13+0x20],1","cmp cl,1")
        join = dest(br,"jne")
        short = seq(ins[br][0],"mov rcx,qword [r13+0x18]","test rcx,rcx")
        if j == 4:
            seq(dest(short,"je"), "lea rsi,@0x64622f0" if alt else "lea rsi,@0x641ccb0", "xor eax,eax")
        else:
            seq(dest(short,"je"), f"mov byte [rsp+{temp:#x}],0")
        sign = seq(ins[short][0],"mov rdx,qword [r13+0x10]","dec rcx","movzx eax,byte [rdx]","inc rdx",
                   "mov qword [r13+0x10],rdx","mov qword [r13+0x18],rcx","test al,al")
        high = seq(dest(sign,"js"),"mov cl,0xe0","cmp al,0xdf",f"ja {join:#x}","cmp al,0x90")
        mid = seq(dest(high,"jae"),"cmp al,0xa0")
        assert seq(dest(mid,"jae"),"mov edx,eax","and dl,0x1f","cmp al,0xc0","movzx eax,al",
                   "mov ecx,0xa0","cmovae ecx,eax","mov eax,edx") == join
        helper = 0x64e2590 if j<4 else 0x64dfeb0
        a = seq(join, "movzx edx,cl","movzx ecx,al",f"lea rdi,[rsp+{temp:#x}]","mov rsi,r13",
                f"call qword @{helper:#x}",f"movzx eax,byte [rsp+{temp:#x}]")
        if j == 4:
            a = seq(a,f"mov rsi,qword [rsp+{temp+8:#x}]")
        branch = seq(a,"cmp al,9")
        dest(branch,"jne")
        if j<4:
            seq(ins[branch][0],f"movzx eax,byte [rsp+{temp+1:#x}]",f"mov byte [rsp+{offset:#x}],al",f"jmp {loop:#x}")
        else:
            seq(ins[branch][0],f"mov qword [rsp+{word:#x}],rsi","mov eax,1",f"mov qword [rsp+{present:#x}],rax",f"jmp {loop:#x}")
        print(f"{table:#x}[{k}] {name} arm={arm:#x} duplicate={dup:#x} helper_slot={helper:#x} output=+{OUT[j]:#x}")
    # The two required fields skip their diagnostics only when populated.
    for i, a in enumerate(required):
        branch = seq(a, f"cmp byte [rsp+{flags[i]:#x}],2")
        ok = dest(branch, "jne")
        after = diagnostic(ins[branch][0], NAMES[i], False, err)
        fail = seq(after,f"movzx eax,byte [rsp+{temp:#x}]",f"movzx ecx,byte [rsp+{temp+1:#x}]",
                   f"mov byte [rsp+{flags[i]:#x}],cl","cmp al,9")
        assert dest(fail, "jne") != ok and ins[fail][0] == ok
    v = "r13" if alt else "r12"
    prior = seq(final, "xor eax,eax","test byte [rsp+0x98],1" if alt else "test byte [rsp+0x60],1",
                "mov r15,qword [rsp+0x68]" if alt else "mov r15,qword [rsp+0x148]", "cmove r15,rax")
    selected = seq(prior, f"test byte [rsp+{present:#x}],1",
                   f"mov {v},qword [rsp+{word:#x}]",f"cmove {v},rax")
    route(selected, save, v+"[dwb]?")
    saved = seq(save,f"mov qword [rsp+{word:#x}],{v}")
    seq(load,f"mov rax,qword [rsp+{word:#x}]","mov qword [rbx+0x2750],rax")
    end_checks = [saved, *required, *defaults, load, emit]
    for lo, hi in itertools.pairwise(end_checks):
        route(lo, hi, rf"\w+ ptr \[rsp\+{word:#x}\]")
    for i, a in enumerate(defaults):
        d = "r15d" if alt and not i else "ecx"
        nxt = seq(a, f"movzx ecx,byte [rsp+{flags[i+2]:#x}]","mov eax,ecx","and al,1","cmp cl,2",
                  "movzx eax,al",f"mov {d},1",f"cmovne {d},eax")
        if d == "ecx":
            spill = (0x2c if alt else 0x28) if i else 0x60
            nxt = seq(nxt,f"mov dword [rsp+{spill:#x}],ecx")
            protect = rf"\w+ ptr \[rsp\+{spill:#x}\]"
        else:
            protect = "r15[dwb]?"
        route(nxt,emit,protect)
    a = seq(emit,f"movzx eax,byte [rsp+{flags[0]:#x}]","mov byte [rbx+0x278c],al",
            f"movzx eax,byte [rsp+{flags[1]:#x}]","mov byte [rbx+0x278d],al")
    if alt:
        a = seq(a,"mov byte [rbx+0x278e],r15b","mov eax,dword [rsp+0x2c]")
    else:
        a = seq(a,"mov eax,dword [rsp+0x60]","mov byte [rbx+0x278e],al","mov eax,dword [rsp+0x28]")
    seq(a, "mov byte [rbx+0x278f],al")


def links():
    seq(0x26a389e,"lea rdi,[rsp+0x68]")
    seq(0x26a38aa,"call 0x1b44f30","cmp byte [rsp+0x68],9")
    seq(0x1b45505,"lea rdi,[rsp+0xa8]","mov rsi,r14","xor edx,edx","call 0x199ce60",
        "cmp dword [rsp+0xa8],2","jne 0x1b450cf")
    seq(0x199cec0,"test al,al","js 0x199cedd")
    seq(0x199cedd,"mov r8b,0xe0","cmp al,0xdf","ja 0x199cf26","cmp al,0x90","jae 0x199cef1",
        "and al,0xf","mov esi,eax","jmp 0x199cf8c")
    seq(0x199cf8c,"movzx ebp,sil","movzx eax,word [rbx+0x22]","test ax,ax","je 0x199f366",
        "dec ax","mov word [rbx+0x22],ax","je 0x199d6ed","mov r14,rdi","mov qword [rsp+0xbfa0],rbx",
        "mov dword [rsp+0xbfa8],ebp","lea rdi,[rsp+0x4060]","lea rsi,[rsp+0xbfa0]","call 0x1850600",
        "mov r15,qword [rsp+0x4060]")
    seq(0x32cb0dc,"call 0x2fd7260")
    seq(0x199cff9,"cmp r15,2","jne 0x199d111")
    copy = "call qword @0x64df508"
    seq(0x199d111,"lea rsi,[rsp+0x4088]","lea rdi,[rsp+0x9820]","mov edx,0x2780",copy)
    seq(0x199d158,"mov eax,dword [rsp+0xbfa8]","test eax,eax","je 0x199d687")
    seq(0x199d687,"lea rdi,[rsp+0x1098]","lea rsi,[rsp+0x97f8]","mov edx,0x27a8",copy)
    seq(0x199d6b6,"lea rsi,[rsp+0x1098]","jmp 0x199d758")
    seq(0x199d758,"mov edx,0x27a8","mov rdi,r14",copy)
    seq(0x1b450cf,"mov edx,0x27a8","lea rdi,[rsp+0x2850]","lea r12,[rsp+0xa8]","mov rsi,r12",
        "mov r13,qword @0x64df508","call r13","mov edi,0x27a8","call qword @0x64df480")
    seq(0x1b4510a,"mov edx,0x27a8","mov qword [rsp+0x38],rax","mov rdi,rax","mov rsi,r12","call r13")
    seq(0x1b45ce5,"mov rax,qword [rsp+0x38]","test rax,rax","jne 0x1b4603a")
    seq(0x1b4603a,"mov qword [rsp+0x90],rax","mov byte [rsp+0x88],9")
    seq(0x1b46060,"movups xmm0,xmmword [rsp+0x88]")
    seq(0x1b46074,"movups xmmword [rbx],xmm0")
    seq(0x26a38b6,"mov rbx,qword [rsp+0x70]")
    seq(0x26a37f6,"mov rdx,rbx")
    seq(0x2cc1249,"call 0x26a3610","mov r15,rdx")
    seq(0x2cc19e4,"mov rdi,r15","mov rsi,rbp")
    seq(0x2cc19ea,"call qword @0x64e73a0")
    seq(0x3c1365c,"mov rbx,rdi","mov rdi,rsp","mov rsi,rbx","call qword @0x64e9630","mov edi,0x42c8")
    seq(0x3c1367b,"mov rsi,rsp","mov edx,0x42c8","mov rdi,rax","mov r14,rax",copy)
    seq(0x3c2e8a7,"mov r14,rsi","mov rbx,rdi")
    seq(0x3c2ebca,"movss xmm0,dword [r14+0x278c]","movaps xmmword [rsp+0x110],xmm0",
        "movups xmm0,xmmword [r14+0x2748]","movaps xmmword [rsp+0x130],xmm0")
    seq(0x3c2f249,"movaps xmm0,xmmword [rsp+0x110]","movss dword [rbx+0x42ac],xmm0")
    seq(0x3c2f2a2,"movaps xmm0,xmmword [rsp+0x130]","movups xmmword [rbx+0x4268],xmm0")
    with SLOTS.open() as stream:
        index = {r["path"]:r for r in csv.DictReader(stream,delimiter="\t")}
    for k, name, x in zip(FIELDS,NAMES,OUT):
        src, dst, width = (0x2748,0x4268,16) if k==55 else (0x278c,0x42ac,4)
        row = index[str(k)]
        assert src <= x and x+(8 if k==55 else 1) <= src+width
        assert row["field"] == name and int(row["compact_offset"],16) == dst+x-src


def codecs():
    seq(0x347f020,"push rbx","movzx r8d,dl","lea eax,[r8 - 0xc0]","cmp eax,0x20","ja 0x347f078")
    seq(0x347f078,"test r8d,r8d","jne 0x347f096","movzx eax,cl","cmp cl,0x3b","mov ecx,0x3b",
        "cmovb ecx,eax","mov byte [rdi+1],cl","mov byte [rdi],9")
    for va, table in [(0x3482411,0x78cfd8),(0x14b7aa5,0x462eb4)]:
        br = seq(va,"movzx r8d,dl","lea eax,[r8 - 0xc0]","cmp eax,0x20")
        dest(br, "ja")
        seq(ins[br][0],f"lea r8,@{table:#x}","movsxd rax,dword [r8+rax*4]","add rax,r8","jmp rax")
        seq(cell(table,1),"mov byte [rdi],2")
    seq(cell(0x78cfd8,2),"xor eax,eax","jmp 0x348254b")
    seq(cell(0x78cfd8,3),"mov al,1","mov byte [rdi+1],al","mov byte [rdi],9")
    seq(cell(0x462eb4,15),"mov rax,qword [rsi+0x10]","mov rcx,qword [rsi+0x18]","cmp rcx,8",
        "jae 0x14b7cf4","add rax,rcx","mov qword [rsi+0x10],rax","mov qword [rsi+0x18],0",
        "mov byte [rdi],1")
    seq(0x14b7cf4,"add rcx,-8","mov rdx,qword [rax]","add rax,8","bswap rdx","mov qword [rsi+0x10],rax",
        "mov qword [rsi+0x18],rcx","mov qword [rdi+8],rdx","mov byte [rdi],9")


print(HERE.name, SHA)
links()
codecs()
reader(False)
reader(True)


def fixtures():
    def imm(a):
        return int(at(a).split(",")[-1],0)

    # Enumerate selector inputs separately from the wire parser. Sentinel 2
    # enters the mov 1 / cmovne block. The qword cmove uses zero for absence.
    def flag(x, cmp_va, default_va, mask_va):
        return imm(default_va) if x == imm(cmp_va) else x & imm(mask_va)

    for b0,b1,b2,b3,word in itertools.product(range(2),range(2),range(3),range(3),
                                             (None,0,0x0123456789abcdef,2**64-1)):
        flags = (b0,b1,b2,b3)
        pairs = [bytes([key,0xc2+x]) for key,x in zip(FIELDS,flags) if x != 2]
        if word is not None:
            pairs.append(b"\x37\xcf"+struct.pack(">Q",word))
        hip3 = flag(b2,0x185ceac,0x185ceb2,0x185ceaa)
        dex = flag(b3,0x185cfb7,0x185cfbd,0x185cfb5)
        assert hip3 == flag(b2,0x2fe3f4c,0x2fe3f52,0x2fe3f4a)
        assert dex == flag(b3,0x2fe4056,0x2fe405c,0x2fe4054)
        output = struct.pack("<4BQ",b0,b1,hip3,dex,0 if word is None else word)
        for row in (pairs,pairs[::-1]):
            data = bytes([0x80+len(row)]) + b"".join(row)
            yield data+b"\xee", len(data), output.hex()
    for key in FIELDS:
        first = b"\xcf"+bytes(8) if key == 55 else b"\xc2"
        prefix = bytes([0x82,key])+first+bytes([key])
        for second in (b"",b"\xc1",first):
            yield prefix+second, len(prefix), f"duplicate-{key}"
        yield bytes([0x81,key]),2,"tag0"
        yield bytes([0x81,key,0xc1,0x22]),3,"tag2"
    for n in range(8):
        yield b"\x81\x37\xcf"+bytes(n),n+3,"tag1"
    yield b"\x81\x17\xc3",3,"missing-38"
    yield b"\x81\x26\xc2",3,"missing-23"


cases = list(fixtures())
probe = Path("work/i11359-pair-b/probe")
lines = subprocess.run([probe], text=True, check=True, capture_output=True,
                       input="".join(b.hex()+"\n" for b,_,_ in cases)).stdout.splitlines()
rows = ["hex\tselected_path\trust"]
for (b,used,outcome), result in zip(cases,lines,strict=True):
    expected = f"{used} {outcome}"
    assert result == expected, (b.hex(),result,expected)
    rows.append(f"{b.hex()}\t{expected}\t{result}")
print(f"Rust projection: {len(lines)}/{len(cases)} including 288 successful projections, 35 rejection cases")

# Re-decode one changed operand/opcode at a time in memory, after the ELF
# identity check. Require the semantic check at that exact instruction to fail.
mutants = [(0x185ceb2,1,1,lambda: reader(False)), (0x2fe405c,1,1,lambda: reader(True)),
           (0x1853c38,2,1,lambda: reader(False)), (0x1852a58,1,1,lambda: reader(False)),
           (0x14b7cff,2,1,codecs), (0x3c2f2aa,3,8,links)]
for a, pos, bit, check in mutants:
    old = ins[a]
    b = bytearray.fromhex(raw[a][1])
    b[pos] ^= bit
    (va,n,op,args), = md.disasm_lite(bytes(b),a)
    ins[a] = (a+n,op+" "+args)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            check()
    except AssertionError as exc:
        assert hex(a) in str(exc), exc
        print(f"rejected {a:#x} {old[1]} -> {ins[a][1]}")
    else:
        raise AssertionError(hex(a))
    finally:
        ins[a] = old
        at(a)

def record(name, content):
    payload = (content+"\n").encode()
    if sys.argv[1:] == ["--write"]:
        (HERE/name).write_bytes(payload)
    else:
        assert (HERE/name).read_bytes() == payload, name
    print(name,hashlib.sha256(payload).hexdigest())


record("cases.tsv","\n".join(rows))
record("records.tsv","va\tfile_offset\tbytes\tdisassembly_or_data\n"+"\n".join(
    f"{a:#x}\t{o:#x}\t{b}\t{s}" for a,(o,b,s) in sorted(raw.items())))
record("frames.tsv","start\tend\tfde\tsha256\n"+"\n".join("\t".join(row) for row in frames))
print(json.dumps(dict(sha256=SHA, fdes=len(frames), records=len(raw), cases=len(lines),
                      mutations_rejected=len(mutants), map_arms=10, defaults=3), sort_keys=True))
