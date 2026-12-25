"""Static, path-specific R9 to ring-row binding. Run from repository root."""
from collections import deque
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack
import sys

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("run without -O")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(raw).hexdigest() == digest
print("RE-006 #3915 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(BytesIO(raw))
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    offset, = elf.address_offsets(va, n)
    return raw[offset:offset+n]


def body(fde, start, end):
    entry = frames._parse_entry_at(fde - eh["sh_addr"])
    assert (entry["initial_location"], entry["address_range"]) == (start, end-start)
    code = {i.address: i for i in md.disasm(read(start, end-start), start)}
    assert max(code) + code[max(code)].size == end
    return code


def asm(i):
    return i.mnemonic + " " + i.op_str


def block(code, start, expected):
    for line in expected:
        i = code[start]
        assert asm(i) == line, (hex(start), asm(i), line)
        start += i.size
    return start


def route(code, goal, extra):
    """One structural witness. Other indirect jumps have no successors."""
    queue = deque([min(code)])
    prev = {min(code): None}
    while queue:
        a = queue.popleft()
        if a == goal:
            result = []
            while a is not None:
                result.append(code[a])
                a = prev[a]
            return result[::-1]
        i = code[a]
        edges = [] if i.mnemonic in ("ret", "ud2", "jmp", "int3") else [a+i.size]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            edges.append(i.operands[0].imm)
        if a in extra:
            edges.append(extra[a])
        for b in edges:
            if b in code and b not in prev:
                queue.append(b)
                prev[b] = a
    raise ValueError("no CFG route")


def stable(path, lo, hi, slot, width):
    """Exclude overlapping direct writes to the tracked fixed-frame byte range."""
    for i in path[lo:hi]:
        assert "rsp" not in [i.reg_name(r) for r in i.regs_access()[1]] or i.mnemonic == "call"
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and i.reg_name(op.mem.base) == "rsp" and op.access & cs.CS_AC_WRITE:
                assert not op.mem.index
                assert op.mem.disp >= slot+width or op.mem.disp+op.size <= slot, hex(i.address)


def caller(code, site, twin, b):
    # Resolve just switch entry 2, a signed table-relative dword.
    jump = site - (0x1f4f if b else 0x19fd)
    base, dest = ("rsi", "rdx") if b else ("rdx", "rax")
    lea = code[jump - (14 if b else 39)]
    assert lea.mnemonic == "lea" and lea.op_str.startswith(base + ", [rip ")
    table = lea.address + lea.size + lea.operands[1].mem.disp
    target = table + unpack("<i", read(table+8, 4))[0]
    before = code[lea.address-2]
    assert asm(before) == f"mov e{dest[1:]}, ecx"
    end = block(code, lea.address+lea.size, [
        f"movsxd {dest}, dword ptr [{base} + {dest}*4]", f"add {dest}, {base}"])
    if not b:
        end = block(code, end, ["movabs r9, 0x8000000000000000", "mov rdx, qword ptr [rsp + 8]",
                                "mov rsi, qword ptr [rsp + 0x20]", "mov r8, qword ptr [rsp + 0x60]"])
    assert end == jump and asm(code[jump]) == "jmp " + dest
    path = route(code, site, {jump: target})
    addresses = [i.address for i in path]
    assert addresses[addresses.index(jump)+1] == target
    ctx, ptr, buf = (0x18, 0xb8, 0xa90) if b else (0x20, 0x198, 0x2e0)
    src, tmp = ("rax", "rcx") if b else ("rcx", "rax")
    save, load, derive, copy = [site-x for x in (
        (0x24b2, 0x1870, 0x186b, 0x120) if b else (0x217d, 0x126b, 0x11d6, 0x122))]
    s, l, d, k = map(addresses.index, (save, load, derive, copy))
    assert s < l < d < k and l > addresses.index(jump)
    assert all(i.mnemonic == "call" or "rsp" not in {i.reg_name(r) for r in i.regs_access()[1]}
               for i in path[s:k])
    assert all(i.mnemonic != "call" and not any(i.reg_name(r).startswith("r9")
               for r in i.regs_access()[1]) for i in path[:s])
    block(code, save, [f"mov qword ptr [rsp + {ctx:#x}], r9"])
    stable(path, s+1, l, ctx, 8)
    block(code, load, [f"mov {src}, qword ptr [rsp + {ctx:#x}]"])
    for i in path[l+1:d]:
        assert i.mnemonic != "call"
        assert not {i.reg_name(r) for r in i.regs_access()[1]} & {src, "e"+src[1:], src[1:], src[1]+"l", src[1]+"h"}
    block(code, derive, [f"lea {tmp}, [{src} + 0x60]", f"mov qword ptr [rsp + {ptr:#x}], {tmp}"])
    assert addresses[d+1] == derive+code[derive].size
    stable(path, d+2, k, ptr, 8)
    block(code, copy, [f"mov rcx, qword ptr [rsp + {ptr:#x}]", "mov eax, dword ptr [rcx + 8]",
                       f"mov dword ptr [rsp + {buf+8:#x}], eax", "mov rax, qword ptr [rcx]",
                       f"mov qword ptr [rsp + {buf:#x}], rax"])
    assert all(i.address+i.size == j.address and i.mnemonic != "call"
               for i, j in zip(path[k:], path[k+1:]))
    stable(path, k+5, -1, buf, 12)
    assert asm(path[-5]) == f"lea rdx, [rsp + {buf:#x}]"
    assert all(not {"rdx", "edx", "dx", "dh", "dl"} & {i.reg_name(r) for r in i.regs_access()[1]}
               for i in path[-4:-1])
    assert asm(path[-1]) == f"call {twin:#x}"
    print(f"{min(code):#x} CFG={len(path)} switch[2]={table:#x}->{target:#x} save={save:#x} "
          f"derive={derive:#x} copy={copy:#x} rdx=rsp+{buf:#x} {site:#x}->{twin:#x}")


def twin(code):
    a = min(code)
    # Check both legs of the capacity condition and the exact store address.
    block(code, a+0x1dc, [
        "mov rcx, qword ptr [rsp + 0x28]", "mov eax, dword ptr [rcx + 8]",
        "mov dword ptr [rsp + 0x74], eax", "mov rax, qword ptr [rcx]",
        "mov qword ptr [rsp + 0x6c], rax", "mov rcx, qword ptr [r14 + 0x30]",
        "mov rax, qword ptr [r14 + 0x48]", "cmp rax, rcx", f"jne {a+0x212:#x}",
        "mov rdi, r14", "add rdi, 0x30"])
    grow = code[a+0x204]
    assert grow.mnemonic == "call" and grow.address+grow.size+grow.operands[0].mem.disp == 0x64e27a8
    block(code, a+0x20a, [
        "mov rcx, qword ptr [r14 + 0x30]", "mov rax, qword ptr [r14 + 0x48]",
        "lea rdx, [rax + 1]", "mov qword ptr [r14 + 0x48], rdx",
        "add rax, qword ptr [r14 + 0x40]", "xor edx, edx", "cmp rax, rcx",
        "cmovae rdx, rcx", "sub rax, rdx", "mov rcx, qword ptr [r14 + 0x38]",
        "shl rax, 5", "mov qword ptr [rcx + rax], r15",
        "mov dword ptr [rcx + rax + 8], ebp", "movups xmm0, xmmword ptr [rsp + 0x68]",
        "movups xmmword ptr [rcx + rax + 0xc], xmm0"])
    path = route(code, a+0x23f, {})
    addrs = [i.address for i in path]
    # One append witness through the shared insert and registration calls.
    check = [(0x2a, "mov r15, rdx"), (0x9e, "cmp dword ptr [r12 + 0xd8], 1"),
             (0xa7, f"jne {a+0x108:#x}"), (0xf5, "mov qword ptr [rsp + 0x28], r15"),
             (0x1af, "call " + ("0x58df360" if a == 0x5911890 else "0x58df790")),
             (0x1d7, "call 0x4dbe910"), (0x1dc, "mov rcx, qword ptr [rsp + 0x28]")]
    indices = [addrs.index(a+off) for off, _ in check]
    assert indices == sorted(indices)
    for (off, expected), idx in zip(check, indices):
        assert asm(path[idx]) == expected, (hex(a+off), asm(path[idx]))
    assert all(not {"rdx", "edx", "dx", "dh", "dl"} & {i.reg_name(r) for r in i.regs_access()[1]}
               for i in path[:indices[0]])
    assert all(not any(i.reg_name(r).startswith("r15") for r in i.regs_access()[1])
               for i in path[indices[0]+1:indices[3]])
    pushes = [asm(i) for i in path[indices[3]+1:indices[-1]]
              if "rsp" in {i.reg_name(r) for r in i.regs_access()[1]} and i.mnemonic != "call"]
    assert pushes == ["push r15", "push qword ptr [rsp + 0x18]", "add rsp, 0x10"]
    assert [asm(i) for i in path[indices[4]-2:indices[4]]] == pushes[:2]
    assert asm(path[indices[4]+1]) == pushes[2]
    stable(path, indices[3]+1, indices[4]-2, 0x28, 8)
    stable(path, indices[4]+2, indices[-1], 0x28, 8)
    print(f"{a:#x} save={a+0xf5:#x} reload={a+0x1dc:#x} stage=[rsp+0x6c,rsp+0x78) "
          f"store={a+0x23f:#x} slot[16:28] <- caller R9[96:108]")


def reject(code, va, old, new, check):
    # Alter a real displacement after ELF authentication, then decode again.
    i = code[va]
    buf = bytearray(i.bytes)
    assert i.disp_size == 1 and buf[i.disp_offset] == old
    buf[i.disp_offset] = new
    changed, = md.disasm(bytes(buf), va)
    try:
        check({**code, va: changed})
    except AssertionError as err:
        assert err.args and err.args[0][0] == hex(va), err
        print(f"REJECT {va:#x} {i.bytes.hex()}->{buf.hex()} {asm(changed)}")
        return
    raise ValueError("corrupt displacement accepted")


for n, (fde, start, end, site) in enumerate([
    (0x138a794, 0x5901dd0, 0x5905ce9, 0x5903fab),
    (0x138a7e8, 0x5905cf0, 0x5909b21, 0x5908216),
    (0x138a840, 0x5909b30, 0x590da49, 0x590bd0b),
    (0x138a894, 0x590da50, 0x5911881, 0x590ff76),
]):
    code = body(fde, start, end)
    caller(code, site, 0x5911b30 if n % 2 else 0x5911890, n % 2)
    if n == 0:
        reject(code, 0x5902dd5, 0x60, 0x68, lambda c: caller(c, site, 0x5911890, False))

for args in [(0x138a8ec, 0x5911890, 0x5911b27), (0x138a980, 0x5911b30, 0x5911dc7)]:
    code = body(*args)
    twin(code)
    reject(code, args[1]+0x23f, 12, 16, twin)
