# SPDX-License-Identifier: MIT
"""RE-012 #11361. Check the inline MessagePack Exchange sequence in #115."""
from bisect import bisect_left
from functools import cache
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import re
import sys

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("Run with assertions enabled")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == SHA and image[18:20] == b"\x3e\x00"
print("RE-012-node115-i11361-positional-exchange Linux x86-64 #115", SHA)
print("python3 -B research/work-items/RE-012-node115-i11361-positional-exchange/verify.py")
print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "x86-64 Intel, ELF VAs")
sec = {s["name"]: s for s in sections(image)}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
shown = set()
facts = []


def read(va, n):
    off, = [s["offset"] + va - s["address"] for s in sec.values()
            if s["type"] != 8 and s["flags"] & 2 and s["address"] <= va
            and va + n <= s["address"] + s["size"]]
    return image[off:off+n]


def word(va):
    return unpack_from("<i", image, va)[0]


# Search only for requested starts. Check the CIE and FDE itself, including
# the PC-relative initial location and range, independently of the next row.
hdr = sec[".eh_frame_hdr"]["address"]
frame = sec[".eh_frame"]
assert hdr == sec[".eh_frame_hdr"]["offset"] and frame["address"] == frame["offset"]
assert read(hdr, 4).hex() == "011b033b" and hdr + 4 + word(hdr+4) == frame["address"]


@cache
def extent(start):
    k = bisect_left(range(word(hdr+8)), start, key=lambda i: hdr + word(hdr+12+8*i))
    row = hdr + 12 + 8*k
    assert hdr + word(row) == start
    f = hdr + word(row+4)
    c = f + 4 - word(f+4)
    assert frame["address"] <= c < c+4+word(c) <= f
    assert f+16 <= f+4+word(f) <= frame["address"] + frame["size"]
    assert word(c+4) == 0 and parse_cie(image, c, c+8, c+4+word(c), 0, 0)["fde_encoding"] == 0x1b
    assert f + 8 + word(f+8) == start
    end = start + word(f+12)
    text = sec[".text"]
    assert text["address"] <= start < end <= text["address"] + text["size"]
    print(f"FDE {f:#x} CIE {c:#x} [{start:#x},{end:#x})")
    return end


@cache
def decode(start):
    end = extent(start)
    body = read(start, end-start)
    # Only materialize detailed operands for instructions actually queried.
    for pc, size, _, _ in md.disasm_lite(body, start):
        code[pc] = body[pc-start:pc-start+size]
    assert pc + size == end


@cache
def instruction(pc, raw):
    i, = md.disasm(raw, pc)
    assert i.size == len(raw)
    return i


def op(pc):
    return instruction(pc, code[pc])


def asm(pc):
    i = op(pc)
    args = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", f"[{pc+i.size+i.disp:#x}]", i.op_str)
    return (i.mnemonic + " " + args).rstrip()


def check(pc, expected):
    for item in expected.split("|"):
        assert asm(pc) == item, (hex(pc), asm(pc), item)
        shown.add(pc)
        pc += op(pc).size
    return pc


def rel(table, index, dest):
    cell = table + 4*index
    raw = read(cell, 4)
    assert table + unpack_from("<i", raw)[0] == dest and dest in code
    facts.append(f"table {table:#x}[{index:#x}] {cell:#x} {raw.hex()} -> {dest:#x}")


def constant(va, value):
    assert read(va, len(value)) == value
    facts.append(f"data {va:#x} {value.hex()} {value!r}")


def bindings():
    rela = sec[".rela.dyn"]
    for addr, slot, info, addend in [(0x8fe20, 0x6464800, 8, 0x457700),
                                     (0x13d6d0, 0x64e2580, 8, 0x348e980),
                                     (0x13dda8, 0x64e27c8, 8, 0x3c31160),
                                     (0x1639b0, 0x64df508, 7 << 32 | 6, 0)]:
        assert 0 <= addr-rela["address"] <= rela["size"]-24 and (addr-rela["address"]) % 24 == 0
        assert unpack_from("<QQq", read(addr, 24)) == (slot, info, addend)
        print(f"RELA {addr:#x} slot {slot:#x} info {info:#x} addend {addend:#x}")
    sym = sec[".dynsym"]["address"] + 7*24
    constant(sec[".dynstr"]["address"] + unpack_from("<I", read(sym, 4))[0], b"memcpy\0")
    constant(0x6464808, (32).to_bytes(8, "little"))
    constant(0x457700, b"struct Exchange with 59 elements")
    constant(0x44a7ff, b"\x0finvalid length \xc0\x0b, expected \xc0\x00")
    constant(0x459f78, b"Time")


def selector():
    for site, branch in [(0x3266af5, 0x32666bf), (0x3266e5e, 0x326709c)]:
        check(site, "lea rdi, [rsp + 0xa8]|mov rsi, r14|xor edx, edx|call 0x32caf70|"
              f"cmp dword ptr [rsp + 0xa8], 2|jne {branch:#x}")
    check(0x32666bf, "mov edx, 0x27a8|lea rdi, [rsp + 0x2850]|lea r12, [rsp + 0xa8]|"
          "mov rsi, r12|mov r13, qword ptr [0x64df508]|call r13")
    check(0x326709c, "lea rdi, [rsp + 0x2850]|lea rsi, [rsp + 0xa8]|mov edx, 0x27a8|"
          "call qword ptr [0x64df508]")
    check(0x32caf9f, "mov rbx, rsi|movzx eax, byte ptr [rsi + 0x20]|movzx esi, byte ptr [rsi + 0x21]|"
          "mov byte ptr [rbx + 0x20], 1|cmp al, 1|jne 0x32cb01c|mov rcx, qword ptr [rbx + 0x18]|"
          "test rcx, rcx|je 0x32cafd9|mov rsi, qword ptr [rbx + 0x10]|dec rcx|movzx eax, byte ptr [rsi]|"
          "inc rsi|mov qword ptr [rbx + 0x10], rsi|mov qword ptr [rbx + 0x18], rcx|test al, al|js 0x32cafed")
    check(0x32cafed, "mov r8b, 0xe0|cmp al, 0xdf|ja 0x32cb036|cmp al, 0x90|jae 0x32cb001|"
          "and al, 0xf|mov esi, eax|jmp 0x32cb09c|cmp al, 0xa0|jae 0x32cb00e|"
          "and al, 0xf|mov esi, eax|jmp 0x32cb140|mov esi, eax|and sil, 0x1f|cmp al, 0xc0|jb 0x32cb360|"
          "movzx r8d, al|lea rcx, [0x720c44]|movsxd r9, dword ptr [rcx + r8*4]|add r9, rcx|jmp r9")
    for marker, dest in [(0x80, 0x32cb09c), (0x90, 0x32cb140), (0xdc, 0x32cb3b7), (0xdd, 0x32cb369),
                         (0xde, 0x32cb2f5), (0xdf, 0x32cb326), (0xc4, 0x32cb390),
                         (0xc5, 0x32cb2cb), (0xc6, 0x32cb2ac)]:
        rel(0x720c44, marker, dest)
    check(0x32cb140, "movzx edx, sil|movzx eax, word ptr [rbx + 0x22]|test ax, ax|je 0x32cd483|"
          "dec ax|mov word ptr [rbx + 0x22], ax|je 0x32cb7fd|mov qword ptr [rsp + 0xf8], rdi|"
          "mov qword ptr [rsp + 0x50], rbx|mov dword ptr [rsp + 0x58], edx|test edx, edx|"
          "mov qword ptr [rsp + 0xe0], rdx|je 0x32cb9ad")
    for pc, size in [(0x32cb3b7, 2), (0x32cb369, 4)]:
        get = ("movzx edx, word ptr [rax]|rol dx, 8|add rax, 2" if size == 2 else
               "mov edx, dword ptr [rax]|add rax, 4|bswap edx")
        check(pc, "mov rax, qword ptr [rbx + 0x10]|mov rcx, qword ptr [rbx + 0x18]|"
              f"cmp rcx, {size}|jb 0x32cb3f6|add rcx, -{size}|{get}|mov qword ptr [rbx + 0x10], rax|"
              "mov qword ptr [rbx + 0x18], rcx|" + ("movzx edx, dx|" if size == 2 else "") + "jmp 0x32cb144")
    check(0x32cb3f6, "add rax, rcx|mov qword ptr [rbx + 0x10], rax|mov qword ptr [rbx + 0x18], 0|"
          "mov byte ptr [rdi + 8], 1|jmp 0x32cafdd")
    check(0x32cafdd, "lea rax, [0x64622f0]|mov qword ptr [rdi + 0x10], rax|jmp 0x32cb801")
    check(0x32cb7fd, "mov byte ptr [rdi + 8], 8|mov qword ptr [rdi], 2|mov rax, rdi")
    check(0x32cb2f5, "mov rax, qword ptr [rbx + 0x10]|mov rcx, qword ptr [rbx + 0x18]|cmp rcx, 2|"
          "jb 0x32cb3f6|add rcx, -2|movzx edx, word ptr [rax]|rol dx, 8|add rax, 2|"
          "mov qword ptr [rbx + 0x10], rax|mov qword ptr [rbx + 0x18], rcx|movzx ebp, dx|jmp 0x32cb0a0")
    check(0x32cb326, "mov rax, qword ptr [rbx + 0x10]|mov rcx, qword ptr [rbx + 0x18]|cmp rcx, 4|"
          "jb 0x32cb3f6|add rcx, -4|mov ebp, dword ptr [rax]|add rax, 4")
    check(0x32cb342, "bswap ebp|mov qword ptr [rbx + 0x10], rax|mov qword ptr [rbx + 0x18], rcx|jmp 0x32cb0a0")
    check(0x32cb0a0, "movzx eax, word ptr [rbx + 0x22]|test ax, ax|je 0x32cd476|dec ax|"
          "mov word ptr [rbx + 0x22], ax|je 0x32cb7fd")
    check(0x32cb390, "mov rcx, qword ptr [rbx + 0x18]|test rcx, rcx|je 0x32cb6d1|"
          "mov rsi, qword ptr [rbx + 0x10]|dec rcx|movzx eax, byte ptr [rsi]|inc rsi|"
          "mov qword ptr [rbx + 0x10], rsi|mov qword ptr [rbx + 0x18], rcx|jmp 0x32cb6f4")
    check(0x32cb6f4, "mov eax, eax|sub rcx, rax|jb 0x32cb783|lea r8, [rsi + rax]|"
          "mov qword ptr [rbx + 0x10], r8|mov qword ptr [rbx + 0x18], rcx")
    check(0x32cb70b, "test dl, dl|jne 0x32cbab1|mov qword ptr [rsp + 0x4060], rsi|"
          "mov qword ptr [rsp + 0x4068], r8|mov qword ptr [rsp + 0x4070], 0|"
          "lea rsi, [rsp + 0x4060]|mov rbx, rdi|call 0x2fe66b0")


# Conditional branches taken for one path with every field present and all
# children successful. All other conditionals fall through. Follow jumps in
# control-flow order, including the backwards edge from 32d049e.
TAKEN = {int(v, 16) for v in """
32cb1c1 32cb602 32cbc95 32ccd25 32ccdc2 32cceb5 32cd034 32cd0fd 32cd3b2
32cd6b6 32cd89d 32cda4a 32cdd28 32cdf50 32cdfc2 32ce062 32ce14f 32ce269
32ce2af 32ce420 32ce50c 32ce6dd 32ce7d6 32ce937 32ceaec 32ced2d 32cef20
32cf196 32cf3be 32cf427 32cf50d 32cf560 32cf6c2 32cf7f9 32cf83b 32cf8f9
32cf948 32cfaff 32cfd66 32cbe52 32ccb22""".split()}


def route(pc, taken):
    path = {}
    used = set()
    while True:
        assert 0x32caf70 <= pc < extent(0x32caf70) and pc not in path
        path[pc] = len(path)
        i = op(pc)
        if i.mnemonic == "ret":
            assert pc == 0x32cb81c and used == taken
            return path
        if i.mnemonic.startswith("j"):
            dst = int(i.op_str, 16)
            assert dst in code and 0x32caf70 <= dst < 0x32d0916
            if pc in taken:
                used.add(pc)
            if pc in taken or i.mnemonic == "jmp":
                pc = dst
                continue
        pc += i.size


def helper(start):
    # All wrapped pulls, including Time, use this checked descriptor prefix.
    decode(start)
    pc = start
    while asm(pc) != "mov eax, dword ptr [rsi + 8]":
        assert pc-start < 32 and op(pc).mnemonic in ("push", "sub", "mov", "movabs")
        pc += op(pc).size
    guard = check(pc, "mov eax, dword ptr [rsi + 8]|test eax, eax")
    assert op(guard).mnemonic == "je" and start < int(op(guard).op_str, 16) < extent(start)
    shown.add(guard)
    pc = guard + op(guard).size
    while op(pc).mnemonic in ("push", "sub"):
        pc += op(pc).size
    check(pc, "dec eax|mov dword ptr [rsi + 8], eax|mov rsi, qword ptr [rsi]")
    return pc


def field_order(path):
    # Track the affine count N-k. Direct reads consume one in the caller.
    # Wrapped reads consume one inside the helper. Neither code address order
    # nor the number of calls alone establishes a slot.
    direct = {0, 1, 2, 3, 4, 5, 11, 19, 21, 34, 35, 36, 40, 49, 51, 52}
    count = {"edx": 0}
    count_reg = {"rax": "eax", "rdx": "edx", "r13": "r13d"}
    remaining, children, pending = None, [], None
    stores, copies = [], {}
    pointers = {"rbx": "cursor", "rdi": "result"}
    for pc in path:
        i = op(pc)
        m, args = i.mnemonic, i.op_str
        dst, _, src = args.partition(", ")
        if m == "call":
            shown.add(pc)
            if args.startswith("0x"):
                slot = len(children)
                target = int(args, 16)
                extent(target)
                assert pointers["rdi"] == 0x1098
                if slot in direct:
                    assert pending and pointers["rsi"] == "cursor"
                    step = f"inline store {pending:#x}"
                else:
                    assert pending is None and pointers["rsi"] == 0x50
                    assert remaining == slot
                    step = f"helper dec {helper(target):#x}"
                    remaining += 1
                assert remaining == slot+1
                children.append(pc)
                facts.append(f"slot {slot:2} {pc:#x} -> {target:#x} {step} remaining=N-{remaining}")
                pending = None
            else:
                assert asm(pc) == "call qword ptr [0x64df508]" or (
                    args == "r14" and pointers["r14"] == "memcpy")
                d, s, n = (pointers[r] for r in ("rdi", "rsi", "edx"))
                copies[pc] = (d, s, n)
                if d != "result":
                    assert d+n <= 0xdc18 and s+n <= 0xdc18 and (s+n <= d or d+n <= s)
                    stores.append((pc, d, n))
            for reg in ("rdi", "rsi", "edx"):
                pointers.pop(reg, None)
            for reg in ("eax", "edx"):
                count.pop(reg, None)
            continue
        if m.startswith("j") or m in ("cmp", "test", "ret"):
            continue
        if "[rsp" in dst:
            assert m.startswith("mov") and i.operands[0].mem.index == 0
            stores.append((pc, i.disp, i.operands[0].size))
            if i.disp == 0x58:
                assert m == "mov" and i.operands[0].size == 4
                remaining = count[src]
                if pc != 0x32cb16b:
                    assert pending is None and remaining == len(children)+1
                    pending = pc
                shown.add(pc)
            continue
        reg = count_reg.get(dst, dst)
        if m == "mov" and src in ("qword ptr [rsp + 0xe0]", "dword ptr [rsp + 0x58]"):
            count[reg] = 0 if i.disp == 0xe0 else remaining
            shown.add(pc)
        elif m == "lea" and dst in ("ebp", "r14d") and src.startswith(("[rax - ", "[rdx - ", "[r13 - ")):
            count[reg] = count[count_reg[i.reg_name(i.operands[1].mem.base)]] - i.disp
            shown.add(pc)
        elif reg in count and m in ("dec", "add"):
            count[reg] += 1 if m == "dec" else -int(src, 0)
            shown.add(pc)
        else:
            count.pop(reg, None)
        if m == "lea" and src.startswith("[rsp + "):
            pointers[dst] = i.disp
        elif m == "mov" and src in pointers:
            pointers[dst] = pointers[src]
        elif m == "mov" and src == "qword ptr [rsp + 0x50]":
            pointers[dst] = "cursor"
        elif m == "mov" and src == "qword ptr [rsp + 0xf8]":
            pointers[dst] = "result"
        elif m == "mov" and dst == "edx" and src.startswith("0x"):
            pointers[dst] = int(src, 16)
        elif asm(pc) == "mov r14, qword ptr [0x64df508]":
            pointers[dst] = "memcpy"
        else:
            pointers.pop(dst, None)
    assert len(children) == remaining == 59 and len(copies) == 39
    assert children[15:18] == [0x32cd290, 0x32cd2dd, 0x32cd32a] and children[58] == 0x32cfe4a
    return stores, copies


def named():
    # Compare against the existing named-map result at the Exchange boundary.
    rel(0x7b2d40, 20-2, 0x3bdb857)
    check(0x3bdb2b4, "add rdx, -2|cmp rdx, 0x31|ja 0x3bdbcc3|lea rcx, [0x7b2d40]|"
          "movsxd rdx, dword ptr [rcx + rdx*4]|add rdx, rcx|jmp rdx")
    for pc, tail, head, dest in [(0x3bdb857, 0x452430, 0x452440, 0x3bdbd31),
                                 (0x3bdb884, 0x455380, 0x454ac0, 0x3bdbd95),
                                 (0x3bdb8b1, 0x455380, 0x450cd0, 0x3bdbdc7)]:
        check(pc, "movdqu xmm0, xmmword ptr [rsi]|movd xmm1, dword ptr [rsi + 0x10]|"
              f"pcmpeqb xmm1, xmmword ptr [{tail:#x}]|pcmpeqb xmm0, xmmword ptr [{head:#x}]|"
              f"pand xmm0, xmm1|pmovmskb ecx, xmm0|cmp ecx, 0xffff|je {dest:#x}")
        assert (read(head, 16) + read(tail, 16) == b"post_only_until_time" + bytes(12)) == (dest == 0x3bdbdc7)
    constant(0x450cd0, b"post_only_until_")
    constant(0x455380, b"time" + bytes(12))
    check(0x3bdbdc7, "mov cl, 0x10|mov byte ptr [rax + 1], cl|mov byte ptr [rax], 9|pop rbx|ret")
    check(0x2fd99b0, "lea rdi, [rsp + 0x2ef0]|call 0x3bdb2b0|jmp 0x2fd789f")
    check(0x2fd7444, "lea r15, [0x655820]")
    check(0x2fd789f, "movzx ecx, byte ptr [rsp + 0x2ef0]|cmp cl, 9|jne 0x2fdc30f|"
          "movzx eax, byte ptr [rsp + 0x2ef1]|movsxd rax, dword ptr [r15 + rax*4]|add rax, r15|jmp rax")
    for idx, arm in [(0, 0x2fd78c1), (16, 0x2fd7f0b), (17, 0x2fd897d)]:
        rel(0x655820, idx, arm)
    check(0x2fd78cf, "lea rdi, [rsp + 0xb38]|mov rsi, r13|xor edx, edx|call 0x332c430")
    check(0x2fd7f0b, "cmp dword ptr [rsp + 0xc0], 0|jne 0x2fe1c59|lea rdx, [0x459f78]|"
          "lea rdi, [rsp + 0xb38]|mov ecx, 4|mov rsi, r13|call 0x2f6fa30|movzx eax, byte ptr [rsp + 0xb38]|"
          "cmp al, 9|jne 0x2fdb3b9|mov eax, dword ptr [rsp + 0xb3c]|mov dword ptr [rsp + 0xc0], eax|"
          "mov rax, qword ptr [rsp + 0xb40]|mov qword ptr [rsp + 0x4b8], rax")
    check(0x2fddec6, "cmp dword ptr [rsp + 0xc0], 0|jne 0x2fddfc7|lea rax, [0x795b76]")
    constant(0x795b76, b"post_only_until_timepost_only_until_height")
    check(0x2fddf14, "lea rsi, [0x4325c4]")
    constant(0x4325c4, b"\x0fmissing field \x60\xc0\x01\x60\x00")
    check(0x2fddf94, "call 0x3046740|movzx eax, byte ptr [rsp + 0xb38]|cmp al, 9|jne 0x2fde5ed")
    check(0x2fda20a, "call qword ptr [0x64e2580]|movzx eax, byte ptr [rsp + 0xb38]|"
          "mov rsi, qword ptr [rsp + 0xb40]|cmp al, 9|jne 0x2fdd897|mov qword ptr [rsp + 0x480], rsi")
    check(0x2fd897d, "cmp qword ptr [rsp + 0x2b8], 1|je 0x2fe0d29|movzx ecx, byte ptr [r13 + 0x20]|"
          "movzx eax, byte ptr [r13 + 0x21]|mov byte ptr [r13 + 0x20], 1|cmp cl, 1|jne 0x2fda1f9")
    check(0x2fda1f9, "movzx edx, cl|movzx ecx, al|lea rdi, [rsp + 0xb38]|mov rsi, r13")
    check(0x2fd72cb, "mov rbx, rdi")
    check(0x2fe4e0d, "mov rax, qword ptr [rsp + 0x480]|mov qword ptr [rbx + 0x2708], rax")
    check(0x2fe4e9c, "mov eax, dword ptr [rsp + 0xc0]|mov dword ptr [rbx + 0x2774], eax|"
          "mov rax, qword ptr [rsp + 0x4b8]|mov qword ptr [rbx + 0x2778], rax")
    check(0x32cb0ba, "mov r14, rdi|mov qword ptr [rsp + 0xbfa0], rbx|mov dword ptr [rsp + 0xbfa8], ebp|"
          "lea rdi, [rsp + 0x4060]|lea rsi, [rsp + 0xbfa0]|call 0x2fd7260|mov r15, qword ptr [rsp + 0x4060]")
    check(0x32cb109, "cmp r15, 2|jne 0x32cb221")
    check(0x32cb221, "lea rsi, [rsp + 0x4088]|lea rdi, [rsp + 0x9820]|mov edx, 0x2780|call qword ptr [0x64df508]")
    check(0x32cb268, "mov eax, dword ptr [rsp + 0xbfa8]|test eax, eax|je 0x32cb797")
    check(0x32cb797, "lea rdi, [rsp + 0x1098]|lea rsi, [rsp + 0x97f8]|mov edx, 0x27a8|call qword ptr [0x64df508]")
    check(0x32cb7c6, "lea rsi, [rsp + 0x1098]|jmp 0x32cb868")
    check(0x32cb868, "mov edx, 0x27a8|mov rdi, r14|call qword ptr [0x64df508]")
    assert 0x4088 - 0x4060 == 0x9820 - 0x97f8 == 0x28 and 0x28 + 0x2780 == 0x27a8


def clocks():
    # Success join of the existing Time text codec. Check the 8+4 source
    # lanes before following the wrapper and the subsequent 4+8 split.
    check(0x2f6fa3d, "mov rbx, rdi|cmp rcx, 0xa|jne 0x2f6fa63")
    check(0x2f6ffbb, "mov rsi, qword ptr [rsp + 0x28]|mov rdx, qword ptr [rsp + 0x30]|"
          "mov rdi, rsp|call 0x472e750|jmp 0x2f6fb86")
    check(0x2f6fb86, "movzx eax, byte ptr [rsp]|cmp al, 9|jne 0x2f70015|mov eax, dword ptr [rsp + 0xc]|"
          "mov dword ptr [rsp + 0x8b], eax|mov rcx, qword ptr [rsp + 4]|mov qword ptr [rsp + 0x83], rcx|"
          "mov dword ptr [rbx + 0xc], eax|mov qword ptr [rbx + 4], rcx|mov byte ptr [rbx], 9")
    check(0x30410d5, "mov rbx, rdi|mov eax, dword ptr [rsi + 8]|test eax, eax|je 0x3041128|dec eax|"
          "mov dword ptr [rsi + 8], eax|mov rsi, qword ptr [rsi]|lea rdx, [0x459f78]|lea rdi, [rsp + 0x30]|"
          "mov ecx, 4|call 0x2f6fa30|movzx eax, byte ptr [rsp + 0x30]|cmp al, 9|jne 0x3041138|"
          "mov eax, dword ptr [rsp + 0x3c]|mov rcx, qword ptr [rsp + 0x34]|mov qword ptr [rsp + 3], rcx|"
          "mov dword ptr [rsp + 0xb], eax|mov dword ptr [rbx + 0xc], eax|mov qword ptr [rbx + 4], rcx|"
          "mov byte ptr [rbx], 9|add rsp, 0x50|pop rbx|ret")
    check(0x3041128, "mov dword ptr [rbx + 4], 0|mov byte ptr [rbx], 9|add rsp, 0x50|pop rbx|ret")
    check(0x304118d, "mov byte ptr [rbx], al|add rsp, 0x50|pop rbx|ret")
    for pc, date, rest, absent in [(0x32cd283, 0x10c, 0x2e0, 0x32cde1b), (0x32cd2d0, 0x108, 0x2d8, 0x32cde40)]:
        check(pc, "lea rdi, [rsp + 0x1098]|lea rsi, [rsp + 0x50]|call 0x30410d0|"
              "movzx eax, byte ptr [rsp + 0x1098]|mov qword ptr [rsp + 0x20], rax|cmp al, 9|jne 0x32cd3dd|"
              f"mov eax, dword ptr [rsp + 0x109c]|mov dword ptr [rsp + {date:#x}], eax|test eax, eax|"
              f"je {absent:#x}|mov rax, qword ptr [rsp + 0x10a0]|mov qword ptr [rsp + {rest:#x}], rax")
    check(0x3043ef8, "mov eax, dword ptr [rsi + 8]|test eax, eax|je 0x3043f3e")
    check(0x3043f3e, "mov qword ptr [rbx + 8], 0|mov byte ptr [rbx], 9")
    check(0x3043f91, "call qword ptr [0x64e2580]|movzx ecx, byte ptr [rsp]|mov rax, qword ptr [rsp + 8]|"
          "cmp cl, 9|jne 0x3043fba|mov qword ptr [rbx + 8], 1|mov qword ptr [rbx + 0x10], rax|mov byte ptr [rbx], 9")
    check(0x32cd32a, "call 0x3043ef0|movzx eax, byte ptr [rsp + 0x1098]|mov qword ptr [rsp + 0x20], rax|"
          "cmp al, 9|jne 0x32cd3dd|cmp dword ptr [rsp + 0x10a0], 1|jne 0x32cde65|"
          "mov rax, qword ptr [rsp + 0x10a8]|mov qword ptr [rsp + 0x2d0], rax")
    check(0x32cc9a9, "mov rax, qword ptr [rsp + 0x2d0]|mov qword ptr [rsp + 0x6768], rax")
    check(0x32cca39, "mov eax, dword ptr [rsp + 0x10c]|mov dword ptr [rsp + 0x67c8], eax|"
          "mov rax, qword ptr [rsp + 0x2e0]|mov qword ptr [rsp + 0x67cc], rax|"
          "mov eax, dword ptr [rsp + 0x108]|mov dword ptr [rsp + 0x67d4], eax|"
          "mov rax, qword ptr [rsp + 0x2d8]|mov qword ptr [rsp + 0x67d8], rax|"
          "mov eax, dword ptr [rsp + 0x104]|mov dword ptr [rsp + 0x67e0], eax")
    assert op(0x32cca5e).disp - 0x4060 == op(0x2fe4ea3).disp
    assert op(0x32cca6d).disp - 0x4060 == op(0x2fe4eb1).disp
    assert op(0x32cc9b1).disp - 0x4060 == op(0x2fe4e15).disp


def boundaries():
    check(0x2f7fed3, "lea rsi, [0x44a7ff]|lea rdx, [rsp + 0x20]|call 0x3046740")
    check(0x30467bd, "mov byte ptr [rbx], 6|add rsp, 0x18|pop rbx|pop r12|pop r14|pop r15|ret")
    for pc, idx in [(0x32cb9ad, 0), (0x32cde1b, 15), (0x32cde40, 16), (0x32cde65, 17),
                    (0x32cfd7b, 56), (0x32d04a3, 58)]:
        setup = f"mov esi, {idx:#x}" if idx else "xor esi, esi"
        check(pc, "lea rdx, [0x6464800]|lea rcx, [0x64624d0]|lea rdi, [rsp + 0x1098]|"
              + setup + "|call 0x2f7fe90")
    check(0x32cde60, "jmp 0x32cd165")
    check(0x32cd186, "jmp 0x32cd3f9")
    check(0x32cbde2, "mov edx, 2")
    check(0x32cbe4e, "cmp rdx, 2|jne 0x32cbe74|mov rdi, qword ptr [rsp + 0xf8]|"
          "mov qword ptr [rdi + 8], r15|movdqa xmm0, xmmword ptr [rsp + 0x40]|"
          "movdqu xmmword ptr [rdi + 0x10], xmm0|mov qword ptr [rdi + 0x20], r13|jmp 0x32cb801")
    for start in (0x32cd3dd, 0x32cde40):
        err = route(start, {0x32cbd8d, 0x32cbdbf})
        assert err[0x32cd3f9] < err[0x32cbde2] < err[0x32cbe54] < err[0x32cb801]
        assert not {0x32cca5e, 0x32ccb73, 0x32ccba2}.intersection(err)
        facts.append(f"error {start:#x} -> 0x32cd3f9 -> 0x32cbde2 -> 0x32cbe54 -> 0x32cb801")
    # The final required field follows an actual default arm at index 57.
    check(0x32cb4e1, "movabs rax, 0x8000000000000001|lea r12, [rax - 1]")
    check(0x32cb5a3, "mov qword ptr [rsp + 0x18], r12")
    for start, empty in [(0x30453af, 0x3045405), (0x30432af, 0x3043305)]:
        check(start, "movabs r14, 0x8000000000000000|mov eax, dword ptr [rsi + 8]|test eax, eax|"
              f"je {empty:#x}")
        check(empty, "mov qword ptr [rbx], r14")
    check(0x32cfbee, "call 0x30453a0|mov r14, qword ptr [rsp + 0x1098]")
    check(0x32cfc66, "movabs rax, 0x8000000000000001|dec rax|cmp r14, rax|je 0x32cfd7b")
    check(0x32cfce9, "call 0x30432a0|mov r14, qword ptr [rsp + 0x1098]")
    check(0x32cfd61, "cmp r14, qword ptr [rsp + 0x18]|jne 0x32cfddd|lea rdi, [rsp + 0xf20]|"
          "call qword ptr [0x64e27c8]|jmp 0x32cfe3d")
    check(0x304433d, "mov eax, dword ptr [rsi + 8]|test eax, eax|je 0x3044399")
    check(0x3044399, "mov qword ptr [rbx], 2")
    check(0x32cfe3d, "lea rdi, [rsp + 0x1098]|lea rsi, [rsp + 0x50]|call 0x3044330|mov rcx, qword ptr [rsp + 0x1098]")
    check(0x32cfe94, "mov qword ptr [rsp + 0x150], rcx|cmp rcx, 3|je 0x32d0500")
    check(0x32cfec1, "cmp dword ptr [rsp + 0x150], 2|je 0x32d04a3")
    check(0x32ccb1c, "mov eax, dword ptr [rsp + 0x58]|test eax, eax|je 0x32ccb5e|"
          "mov rcx, qword ptr [rsp + 0xe0]|sub ecx, eax|jb 0x32cd531|mov byte ptr [rsp + 0x9800], 4|"
          "mov dword ptr [rsp + 0x9804], ecx|mov qword ptr [rsp + 0x97f8], 2|lea rdi, [rsp + 0x4060]|"
          "call 0x3007980|jmp 0x32ccb79|lea rdi, [rsp + 0x97f8]|lea rsi, [rsp + 0x4060]|"
          "mov edx, 0x27a8|call qword ptr [0x64df508]|movzx eax, word ptr [rbx + 0x22]|cmp ax, -1|"
          "je 0x32cd4a2|inc eax|mov word ptr [rbx + 0x22], ax|lea rsi, [rsp + 0x97f8]|mov edx, 0x27a8|"
          "mov rdi, qword ptr [rsp + 0xf8]|call qword ptr [0x64df508]|mov rdi, qword ptr [rsp + 0xf8]|jmp 0x32cb808")
    excess = route(0x32ccb24, set())
    assert excess[0x32ccb43] < excess[0x32ccb57] < excess[0x32ccba2] and 0x32ccb73 not in excess


def placement(path, stores, copies):
    check(0x32cb186, "lea rdi, [rsp + 0x1098]|mov rsi, rbx|xor edx, edx|call 0x332c430|"
          "mov r14, qword ptr [rsp + 0x1098]|mov r12, qword ptr [rsp + 0x10a0]|"
          "movups xmm0, xmmword ptr [rsp + 0x10a8]|mov r13, qword ptr [rsp + 0x10b8]|"
          "cmp r14, 2|movaps xmmword ptr [rsp + 0x40], xmm0|jne 0x32cb457")
    check(0x32cb457, "lea rsi, [rsp + 0x10c0]|lea r15, [rsp + 0x7258]|mov edx, 0xb78|mov rdi, r15|"
          "call qword ptr [0x64df508]|mov qword ptr [rsp + 0x7238], r12|movdqa xmm0, xmmword ptr [rsp + 0x40]|"
          "movdqu xmmword ptr [rsp + 0x7240], xmm0|mov qword ptr [rsp + 0x7250], r13|mov qword ptr [rsp + 0x7230], r14")
    check(0x32cfedf, "mov r14, qword ptr [0x64df508]|mov edx, 0xd0|call r14|mov r13, qword ptr [rsp + 0x7230]|"
          "mov r12, qword ptr [rsp + 0x7238]|movups xmm0, xmmword ptr [rsp + 0x7240]|"
          "movaps xmmword ptr [rsp + 0x20], xmm0|mov rbp, qword ptr [rsp + 0x7250]|"
          "lea rdi, [rsp + 0xcb58]|mov edx, 0xb78|mov rsi, r15|call r14")
    check(0x32d03c8, "mov rdx, r13")
    check(0x32d043b, "mov r13d, r12d|shr r13d, 8|mov r15d, r12d|shr r15d, 0x10|mov rcx, r12|"
          "shr rcx, 0x20|mov r14, rbp|shr r14, 8")
    check(0x32d0494, "movaps xmm0, xmmword ptr [rsp + 0x20]|movaps xmmword ptr [rsp + 0x40], xmm0|jmp 0x32cbe27")
    check(0x32cbe27, "shl rcx, 0x20|shl r15d, 0x10|or r15, rcx|movzx eax, r13b|shl eax, 8|"
          "or rax, r15|movzx r15d, r12b|or r15, rax|shl r14, 8|movzx r13d, bpl|or r13, r14")
    check(0x32cbe74, "lea rdi, [rsp + 0x4088]|lea rsi, [rsp + 0xcb58]|mov r14, qword ptr [0x64df508]|"
          "mov rbp, rdx|mov edx, 0x10c0|call r14")
    check(0x32cc231, "mov qword ptr [rsp + 0x4060], rbp|mov qword ptr [rsp + 0x4068], r15|"
          "movaps xmm0, xmmword ptr [rsp + 0x40]|movups xmmword ptr [rsp + 0x4070], xmm0|mov qword ptr [rsp + 0x4080], r13")
    assert copies[0x32cb46f] == (0x7258, 0x10c0, 0xb78)
    assert copies[0x32cff23] == (0xcb58, 0x7258, 0xb78)
    assert copies[0x32cbe93] == (0x4088, 0xcb58, 0x10c0)
    assert copies[0x32ccb73] == (0x97f8, 0x4060, 0x27a8)
    assert copies[0x32ccba2] == ("result", 0x97f8, 0x27a8)

    # The prefix is kept in callee-saved registers across the copy calls.
    for first, last, names in [
        (0x32cb45f, 0x32cff20, "r15 r15d r15w r15b"),
        (0x32cfeee, 0x32d03c8, "r13 r13d r13w r13b"),
        (0x32cfef6, 0x32d043b, "r12 r12d r12w r12b"),
        (0x32cff0b, 0x32d0450, "rbp ebp bp bpl"),
        (0x32d03c8, 0x32cbe8b, "rdx edx dx dl dh"),
        (0x32cbe8b, 0x32cc231, "rbp ebp bp bpl r15 r15d r15w r15b r13 r13d r13w r13b"),
    ]:
        for pc in list(path)[path[first]+1:path[last]]:
            i = op(pc)
            assert not set(names.split()).intersection(i.reg_name(r) for r in i.regs_access()[1])
            if names.startswith("rdx"):
                assert i.mnemonic != "call"

    def live(writer, reader, base, size):
        assert path[writer] < path[reader]
        for pc, dst, n in stores:
            if path[writer] < path[pc] < path[reader]:
                assert dst+n <= base or base+size <= dst, (hex(pc), hex(base))
        facts.append(f"live [{base:#x},{base+size:#x}) {writer:#x} -> {reader:#x}")

    live(0x32cb15e, 0x32ccb9a, 0xf8, 8)
    live(0x32cb166, 0x32ccb1c, 0x50, 8)
    live(0x32cb171, 0x32ccb1c, 0xe0, 8)
    live(0x32cb5a3, 0x32cfd61, 0x18, 8)
    live(0x32cb494, 0x32cfeee, 0x7230, 0x28)
    live(0x32cb46f, 0x32cff23, 0x7258, 0xb78)
    live(0x32cff23, 0x32cbe93, 0xcb58, 0xb78)
    live(0x32cff06, 0x32d0494, 0x20, 16)
    live(0x32d0499, 0x32cc241, 0x40, 16)
    live(0x32cc24e, 0x32ccb73, 0x4060, 0x28)
    live(0x32cbe93, 0x32ccb73, 0x4088, 0xb78)
    live(0x32cd2fe, 0x32cca57, 0x108, 4)
    live(0x32cd315, 0x32cca65, 0x2d8, 8)
    live(0x32cd35a, 0x32cc9a9, 0x2d0, 8)
    live(0x32cca5e, 0x32ccb73, 0x67d4, 4)
    live(0x32cca6d, 0x32ccb73, 0x67d8, 8)
    live(0x32cc9b1, 0x32ccb73, 0x6768, 8)
    live(0x32ccb73, 0x32ccba2, 0x97f8, 0x27a8)
    for off, n in [(0x28, 8), (0x60, 12), (0x6c, 12)]:
        assert off+n <= 0xba0
        pos = 0x1098 + off
        for pc in [0x32cb46f, 0x32cff23, 0x32cbe93, 0x32ccb73, 0x32ccba2]:
            dst, src, size = copies[pc]
            assert src <= pos < pos+n <= src+size
            pos += (0 if dst == "result" else dst) - src
        assert pos == off
        facts.append(f"Locus +{off:#x} size {n} -> Exchange +{pos:#x}")


def verify():
    selector()
    named()
    path = route(0x32cb144, TAKEN)
    stores, copies = field_order(path)
    clocks()
    boundaries()
    placement(path, stores, copies)
    for pc in path:
        if op(pc).mnemonic.startswith("j"):
            shown.add(pc)
    shown.add(0x32ccab0)  # unrelated later write used in the overlap control
    for pc, (dst, src, size) in copies.items():
        dest = hex(dst) if isinstance(dst, int) else dst
        facts.append(f"memcpy {pc:#x} dst={dest} src={src:#x} size={size:#x}")
    print("Selected path", len(path), "instructions,", len(copies), "memcpy calls")
    print("Slot order follows decoded branches, with 16 inline and 43 descriptor pulls")
    for row in facts:
        print(row)
    print("Selected instructions (RIP-relative operands shown as resolved VAs)")
    for pc in sorted(shown):
        print(f"{pc:#x} {code[pc].hex():<22} {asm(pc)}")


def controls():
    # Mutate one operand in a local instruction at a time, after pinning the
    # ELF. Require a valid same-size decode and rejection by that specific test.
    path = route(0x32cb144, TAKEN)

    def count_check():
        field_order(path)

    def copy_check():
        placement(path, *field_order(path))

    cases = [
        (selector, 0x3266e6b, 4), (selector, 0x32cb38b, 4), (selector, 0x32cb3c3, 1),
        (selector, 0x32cb73a, 4), (named, 0x3bdbdc7, 1), (named, 0x2fe4ea3, 4),
        (count_check, 0x32cbbfb, 1), (count_check, 0x3043d61, 4),
        (clocks, 0x30410e7, 1), (clocks, 0x30410f8, 4), (clocks, 0x3041118, 4),
        (clocks, 0x3041128, 4), (clocks, 0x32cd2dd, 4), (clocks, 0x32cd2ef, 1),
        (clocks, 0x32cd307, 1), (clocks, 0x32cd315, 8), (clocks, 0x32cca5e, 4),
        (clocks, 0x32cca6d, 8), (clocks, 0x32cc9b1, 8), (boundaries, 0x32cde56, 1),
        (boundaries, 0x32cfd70, 8), (boundaries, 0x32cfec9, 1), (boundaries, 0x32ccb22, 1),
        (boundaries, 0x32ccb34, 1), (boundaries, 0x32ccb95, 8), (copy_check, 0x32cb193, 4),
        (copy_check, 0x32cb45f, 8), (copy_check, 0x32cff1b, 8), (copy_check, 0x32cbe74, 8),
        (copy_check, 0x32cc246, 8), (copy_check, 0x32ccab0, 0x30), (clocks, 0x2f6fbaa, 4),
    ]
    for test, pc, delta in cases:
        original = code[pc]
        i = op(pc)
        at = i.imm_offset or i.disp_offset
        assert at and pc in shown
        new = bytearray(original)
        new[at] ^= delta
        code[pc] = bytes(new)
        try:
            changed = asm(pc)
            try:
                test()
            except AssertionError as e:
                if pc == 0x32ccab0:
                    assert e.args == (("0x32ccab0", "0x67d8"),)
                print(f"REJECT {pc:#x} {original.hex()} -> {new.hex()} {changed} ({test.__name__})")
            else:
                raise ValueError(f"missed change at {pc:#x}")
        finally:
            code[pc] = original
    return len(cases)


if __name__ == "__main__":
    for start in (0x3266520, 0x32caf70, 0x2fd7260, 0x3bdb2b0, 0x2f7fe90, 0x3046740, 0x2f6fa30):
        decode(start)
    for start in (0x2fe66b0, 0x472e750, 0x348e980, 0x3007980, 0x3c31160):
        extent(start)
    bindings()
    verify()
    n = controls()
    print(f"PASS {n}/{n} controls rejected. Exchange +0x2774..+0x2780 from slot 16.")
