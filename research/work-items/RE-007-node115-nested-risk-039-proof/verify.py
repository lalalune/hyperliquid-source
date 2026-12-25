"""Static Linux AMD64 #115 spot value caller comparison. Run from repo root."""
import hashlib
import io
import platform
import re
import struct
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
blob = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(blob).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(io.BytesIO(blob))
print(digest, "python", platform.python_version(), "capstone", cs.__version__, "elftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(name, va, size):
    section = elf.get_section_by_name(name)
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    pos = section["sh_offset"] + offset
    return blob[pos:pos + size]


rela = {slot: target for slot, info, target in
        struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
code = {}


def body(start, length, fde, cie=0xca6ed8):
    size, back, pc, extent = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert size >= 12 and fde + 4 - back == cie
    assert read(".eh_frame", cie + 4, 4) == bytes(4)
    assert (fde + 8 + pc, extent) == (start, length)
    raw = read(".text", start, length)
    ins = list(md.disasm(raw, start))
    assert sum(i.size for i in ins) == length
    entries = {i.address for i in ins}
    edges = [i.operands[0].imm for i in ins if i.group(cs.CS_GRP_JUMP)
             and i.operands[0].type == cs.CS_OP_IMM]
    assert all(t in entries for t in edges if start <= t < start + length)
    code.update((i.address, i) for i in ins)
    print(f"fde={fde:x} {start:x}+{length} insns={len(ins)} directBranches={len(edges)}",
          hashlib.sha256(raw).hexdigest())
    return ins


a, b = 0x560dd90, 0x560eb10
left = body(a, b-a, 0xf87248)
right = body(b, b-a, 0xf87298)
body(0x3bf4cb0, 751, 0xe4f7b0)
body(0x4524e40, 369, 0x12aa518, 0x103d604)
body(0x1680c30, 82, 0xcc3024)


def rip(i):
    assert any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)
    return i.address + i.size + i.disp


def compare():
    counts = Counter()
    fields = []
    peers = []
    for x, y in zip(left, right, strict=True):
        assert y.address - x.address == b-a and x.size == y.size and x.id == y.id
        diff = {k for k in range(x.size) if x.bytes[k] != y.bytes[k]}
        if not diff:
            assert "rip" not in x.op_str
            if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == cs.CS_OP_IMM:
                assert a <= x.operands[0].imm < b
                assert x.operands[0].imm - a == y.operands[0].imm - b
            continue
        off = x.disp_offset
        if "rip" in x.op_str:
            assert rip(x) == rip(y)
            kind = "sameRIPtarget"
        elif x.mnemonic == "call":
            off = x.imm_offset
            assert x.imm_size == y.imm_size == 4 and y.imm_offset == off
            u, v = x.operands[0].imm, y.operands[0].imm
            kind = "sameCall" if u == v else "differentCall"
            if u != v:
                peers.append((x.address, u, v))
        else:
            assert x.disp - y.disp == 0xb70
            fields.append(f"{x.address:x}:{x.disp:x}/{y.disp:x}")
            kind = "layout"
        if kind in ("layout", "sameRIPtarget"):
            for ins in (x, y):
                assert ins.disp_offset == off == ins.size - 4
                assert struct.unpack("<i", ins.bytes[off:])[0] == ins.disp
        assert diff <= set(range(off, off + 4))
        counts[kind] += 1
        counts["rawUnequal"] += len(diff)
    assert peers == [(0x560e478, 0x5ab80d0, 0x5ab7f60), (0x560ea44, 0x5589510, 0x55890d0),
                     (0x560ea6c, 0x5589950, 0x558a600)]
    print(dict(counts), "rawEqual", b-a-counts["rawUnequal"])
    print("layout", *fields)
    print("unresolved", *(f"{s:x}:{u:x}/{v:x}" for s, u, v in peers))


compare()


def seq(addr, expected):
    start = addr
    for want in expected.split(";"):
        i = code[addr]
        actual = (i.mnemonic + " " + i.op_str).strip()
        if "rip" in actual:
            actual = re.sub(r"\[rip[^]]*\]", f"@{rip(i):x}", actual)
        assert actual == want, (hex(addr), actual, want)
        addr += i.size
    print(f"{start:x}", read(".text", start, addr-start).hex())


def bindings(rel):
    assert rel[0x64e7b60] == 0x3bf4cb0
    assert rel[0x64e4ea8] == 0x4524e40
    assert rel[0x64df6a0] == 0x1680c30


bindings(rela)
print("RELATIVE", *(f"{s:x}->{rela[s]:x}" for s in [0x64e7b60, 0x64e4ea8, 0x64df6a0]))
seq(0x3bf4edb, "mov rax, r12;add rax, rbp;jb 0x3bf4f0b;mov rdi, qword ptr [rsp + 8];mov rbp, rax;cmp rdi, 2;jne 0x3bf4e10;jmp 0x3bf4dc0")
seq(0x3bf4f0b, "xor edi, edi;lea rsi, @64765d0;call qword ptr @64e4ea8;mov rax, 0xffffffffffffffff;add r12, rbp;jb 0x3bf4ee3")
seq(0x3bf4e10, "lea rdi, [rsp + 8];call 0x37c4880;test rax, rax;je 0x3bf4f3a")
seq(0x3bf4f3a, "mov rax, rbp;add rsp, 0x68;pop rbx;pop r12;pop r13;pop r14;pop r15;pop rbp;ret")
seq(0x4524e7e, "movups xmm0, xmmword ptr [rsi];mov eax, dword ptr [rsi + 0x10];movups xmmword ptr [rsp + 8], xmm0;mov dword ptr [rsp + 0x18], eax;movzx edx, dil;lea rsi, @64fdb08;lea rdi, [rsp + 0x20];lea rcx, [rsp + 8];call 0x3cded00")

for d in (0, b-a):
    extra = 0xb70 if d == 0 else 0
    seq(0x560e478+d, f"call {0x5ab80d0 if not d else 0x5ab7f60:#x};mov rbx, rax;"
        "mov rax, qword ptr [r12 + 0x790];mov qword ptr [rsp + 0x10], rax;"
        f"lea rdi, [r12 + 0x80];lea rdx, [r12 + {0x3ad8+extra:#x}];"
        "mov eax, dword ptr [r15 + 0x10];mov dword ptr [rsp + 0x80], eax;"
        "movupd xmm0, xmmword ptr [r15];movapd xmmword ptr [rsp + 0x70], xmm0;"
        "lea rsi, [rsp + 0x70];call qword ptr @64e7b60;test rax, rax;"
        f"js {0x560eaeb+d:#x};mov qword ptr [rsp + 0x38], r14;"
        "mov qword ptr [rsp + 0x130], rax;mov qword ptr [rsp + 0x30], rbx;"
        f"mov r13, qword ptr [r12 + {0x7d0+extra:#x}];test r13, r13;je {0x560e70e+d:#x};"
        f"mov rbx, qword ptr [r12 + {0x7c8+extra:#x}];xor r14d, r14d")
    seq(0x560eaeb+d, "lea rdi, @91c311;lea rcx, @64a19d0;lea r8, @64a12e0;"
        "lea rdx, [rsp + 0x1f];mov esi, 0x2b;call qword ptr @64df6a0")
    seq(0x560e640+d, f"mov rcx, r14;add rcx, rax;jo {0x560e6d5+d:#x};mov r14, rcx;"
        f"add rbx, 0x510;dec r13;jne {0x560e500+d:#x};jmp {0x560e711+d:#x}")
    seq(0x560e6d5+d, "sar rcx, 0x3f;movabs rdx, 0x8000000000000000;xor rcx, rdx;"
        "add r14, rax;cmovo r14, rcx;xor edi, edi;lea rsi, @64aa3b0;call qword ptr @64e4ea8;"
        f"add rbx, 0x510;dec r13;jne {0x560e500+d:#x};jmp {0x560e711+d:#x}")
    seq(0x560e70e+d, "xor r14d, r14d;mov rcx, qword ptr [rsp + 0x130];mov rbx, rcx;"
        f"add rbx, r14;jo {0x560eab2+d:#x};mov r13d, dword ptr [rsp + 0xc];"
        "mov rax, qword ptr [rsp + 0x20];mov r14, qword ptr [rsp + 0x38];"
        "mov rcx, qword ptr [rsp + 0x30];cmp rcx, qword ptr [rsp + 0x10];"
        f"jae {0x560e793+d:#x};mov rcx, qword ptr [r12 + 0x798];cmp rbx, rcx;jge {0x560e793+d:#x}")
    seq(0x560eab2+d, "sar rbx, 0x3f;movabs rax, 0x8000000000000000;xor rbx, rax;"
        f"add rcx, r14;lea rsi, @64a1340;cmovno rbx, rcx;xor edi, edi;call qword ptr @64e4ea8;jmp {0x560e725+d:#x}")
    seq(0x560e77a+d, f"mov word ptr [r14], 0x187;divpd xmm1, xmmword ptr @4551b0;"
        f"movupd xmmword ptr [r14 + 8], xmm1;jmp {0x560e3d1+d:#x}")
    assert not any(i.group(cs.CS_GRP_JUMP) or i.mnemonic == "call"
                   for va, i in code.items() if 0x560e74d+d <= va < 0x560e77a+d)

assert struct.unpack("<dd", read(".rodata", 0x4551b0, 16)) == (100., 1000000.)
msg = read(".rodata", 0x91c311, 43)
assert msg == b"called `Result::unwrap()` on an `Err` value"
print(msg.decode(), "divisors 100 1000000")


def location(slot, raw, name, line):
    length, row, col = struct.unpack("<QII", raw)
    path = read(".rodata", rela[slot], length)
    assert (path, row, col) == (b"l1/src/qtys/" + name, line, 1)
    print(f"{slot:x}->{rela[slot]:x}", raw.hex(), path.decode(), row, col)


for slot, name, line in [(0x64765d0, b"mod.rs", 833), (0x64aa3b0, b"mod.rs", 834),
                         (0x64a1340, b"impl_ntl.rs", 16), (0x64a12e0, b"mod.rs", 847)]:
    location(slot, read(".data.rel.ro", slot+8, 16), name, line)


def reject(label, check, *args):
    try:
        check(*args)
    except AssertionError:
        print("rejected", label)
        return
    raise AssertionError("accepted " + label)


reject("report redirected to fold", bindings, rela | {0x64e4ea8: rela[0x64e7b60]})
bad = bytearray(read(".data.rel.ro", 0x64765d8, 16))
bad[8] ^= 1
reject("fold line low bit", location, 0x64765d0, bad, b"mod.rs", 833)
