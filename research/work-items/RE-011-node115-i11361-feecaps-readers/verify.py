# SPDX-License-Identifier: MIT
"""Selected #115 reply dataflow and typed transaction JSON edges. Read-only."""
import bisect
import hashlib
import json
from pathlib import Path
import platform
import struct
import sys
from collections import deque

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import parse_cie, pcrel, sdata4, uleb

if not __debug__:
    sys.exit("Run without -O")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = "artifacts/node/115/hl-node"
source = next(x for x in json.loads((ROOT / "provenance/artifacts.json").read_text())["files"]
              if x["path"] == TARGET)
data = (ROOT / TARGET).read_bytes()
assert len(data) == source["size"] and hashlib.sha256(data).hexdigest() == source["sha256"] == DIGEST
assert struct.unpack_from("<H", data, 18)[0] == 62
packet = Path(__file__).resolve().parent.relative_to(ROOT)
print(packet.name, "Linux x86-64 node #115", DIGEST)
print(f"python3 -B {packet}/verify.py")
print("Python", platform.python_version(), "Capstone", cs.__version__, "Intel x86-64 linked ELF VA")
sec = {r["name"]: r for r in sections(data)}
for name in (".rodata", ".eh_frame_hdr", ".eh_frame"):
    assert sec[name]["address"] == sec[name]["offset"]
text = sec[".text"]
bias = text["address"] - text["offset"]
assert bias == 0x1000
hdr = sec[".eh_frame_hdr"]["address"]
frame = sec[".eh_frame"]["address"]
limit = frame + sec[".eh_frame"]["size"]
assert data[hdr:hdr+4].hex() == "011b033b" and hdr + 4 + struct.unpack_from("<i", data, hdr+4)[0] == frame
count, = struct.unpack_from("<I", data, hdr+8)
assert count * 8 + 12 == sec[".eh_frame_hdr"]["size"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code, owner, extents = {}, {}, {}
used, literals, slots = set(), {}, {}
MEMCPY = 0x64df508


def load(start):
    """Binary search the header, then decode this actual .eh_frame record and CIE."""
    if start in extents:
        return
    def key(j):
        return hdr + struct.unpack_from("<i", data, hdr+12+8*j)[0]
    j = bisect.bisect_left(range(count), start, key=key)
    assert j < count and key(j) == start and (j+1 == count or key(j+1) != start)
    f = hdr + struct.unpack_from("<i", data, hdr+16+8*j)[0]
    length, delta = struct.unpack_from("<II", data, f)
    cie = f + 4 - delta
    n, zero = struct.unpack_from("<II", data, cie)
    end = f + 4 + length
    assert frame <= cie < cie+4+n <= f < end <= limit and not zero
    c = parse_cie(data, cie, cie+8, cie+4+n, frame, frame)
    assert c["fde_encoding"] == 0x1b
    begin, pos = pcrel(data, f+8, end, frame, frame)
    size, pos = sdata4(data, pos, end)
    aug, pos = uleb(data, pos, end)
    assert pos+aug <= end and begin == start and size > 0
    if c["lsda_encoding"] is not None:
        assert aug == 4
        pcrel(data, pos, pos+aug, frame, frame)
    else:
        assert aug == 0
    stop = start + size
    assert text["address"] <= start < stop <= text["address"] + text["size"]
    body = data[start-bias:stop-bias]
    pos = start
    for i in md.disasm(body, start):
        assert i.address == pos and pos not in code
        code[pos], owner[pos] = i, start
        pos += i.size
    assert pos == stop
    extents[start] = (stop, f, cie, hashlib.sha256(body).hexdigest())


def ins(pc):
    used.add(pc)
    return code[pc]


def asm(i):
    return (i.mnemonic + " " + i.op_str).strip()


def expect(pc, expected):
    i = ins(pc)
    assert asm(i) == expected, (hex(pc), asm(i), expected)
    return pc+i.size


def seq(pc, *ops):
    for op in ops:
        pc = expect(pc, op)
    return pc


def rip(pc):
    i = ins(pc)
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return pc+i.size+op.mem.disp


def ref(pc, operation):
    assert asm(ins(pc)).startswith(operation + "[rip "), hex(pc)
    return rip(pc)


def ro(addr, size):
    r = sec[".rodata"]
    assert r["address"] <= addr <= r["address"]+r["size"]-size
    b = data[addr:addr+size]
    literals[addr] = b
    return b


def word(pc, reg, value):
    addr = ref(pc, f"lea {reg}, ")
    assert ro(addr, len(value)) == value.encode(), hex(pc)


def slot(addr, dest):
    assert reloc.get(addr) == (8, dest), (hex(addr), reloc.get(addr), hex(dest))
    assert slots.setdefault(addr, dest) == dest


def call(pc, dest):
    expect(pc, f"call {dest:#x}")


def indirect(pc, addr, dest):
    assert ref(pc, "call qword ptr ") == addr
    slot(addr, dest)


def section(name):
    s = sec[name]
    return memoryview(data)[s["offset"]:s["offset"]+s["size"]]


# Only the selected tables and GOT region are needed.
reloc = {}
for at, kind, addend in struct.iter_unpack("<QQq", section(".rela.dyn")):
    if 0x6445600 <= at <= 0x6445860 or 0x6450788 <= at <= 0x6450be0 or at in (
            MEMCPY, 0x64df6f0, 0x64e2198, 0x64e2250, 0x64e2258):
        assert at not in reloc
        reloc[at] = (kind, addend)
assert reloc[MEMCPY] == (7 << 32 | 6, 0)
sym, = struct.unpack_from("<I", section(".dynsym"), 7*24)
assert section(".dynstr")[sym:sym+7] == b"memcpy\0"


def path(start, stop, *via):
    """One directed instruction path, requiring the given intermediate PCs in order."""
    result = []
    for end in (*via, stop):
        todo, prev = deque([start]), {start: None}
        while todo and end not in prev:
            pc = todo.popleft()
            i = code[pc]
            nxt = [] if i.mnemonic in ("jmp", "ret", "ud2", "int3") else [pc+i.size]
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                nxt.append(i.operands[0].imm)
            for x in nxt:
                if owner.get(x) == owner[start] and x not in prev:
                    todo.append(x)
                    prev[x] = pc
        assert end in prev, (hex(start), hex(end))
        back = []
        pc = end
        while pc != start:
            pc = prev[pc]
            back.append(pc)
        used.update(x for x in back if code[x].group(cs.CS_GRP_JUMP))
        result.extend(reversed(back))
        start = end
    return result


# Byte origins along the selected normal-return copy paths. No target instructions
# are run. Only explicit moves, frame-relative addresses and memcpy propagate
# origins. Other register definitions discard them. Unrelated pointers must
# not alias the live result. Offsets in different spaces never coincide.
def transfer(start, end, size, incoming, outgoing, *via, result_offset=0):
    regs = {"rsp": ("stack", 0)}
    if outgoing is None:
        regs["r14"] = ("out", 0)
    memory = {}
    if incoming is None:
        regs["rdx"] = ("arg", 0)
        origin = ("arg", outgoing)
    else:
        origin = ("stack", incoming)
    def plus(base, d):
        if isinstance(base, tuple) and len(base) == 2 and isinstance(base[0], str):
            return (base[0], base[1]+d)
    def store(ptr, values):
        if ptr is not None:
            for k, v in enumerate(values):
                memory[plus(ptr, k)] = v
    def read(ptr, n):
        return [memory.get(plus(ptr, k)) for k in range(n)]
    store(origin, list(range(size)))
    copies = []
    for pc in path(start, end, *via):
        i = code[pc]
        ops = i.operands
        def address(op):
            m = op.mem
            if m.base == cs.x86.X86_REG_RIP:
                return ("rip", pc+i.size+m.disp)
            if not m.index:
                return plus(regs.get(i.reg_name(m.base)), m.disp)
        def value(op):
            if op.type == cs.CS_OP_REG:
                return regs.get(i.reg_name(op.reg))
            if op.type == cs.CS_OP_IMM:
                return op.imm
            ptr = address(op)
            if ptr == ("rip", MEMCPY):
                return "memcpy"
            v = read(ptr, op.size)
            if v[0] and isinstance(v[0], tuple) and v[0][0] == "pointer":
                return v[0][1]
            return v
        if i.mnemonic == "call":
            if value(ops[0]) == "memcpy":
                dst, src, n = (regs[r] for r in ("rdi", "rsi", "edx"))
                assert dst and src and 0 < n <= 0x3c0
                store(dst, read(src, n))
                used.update(x for x in range(pc-24,pc) if x in code and code[x].mnemonic == "mov"
                            and code[x].op_str == f"edx, {n:#x}")
                copies.append(f"{pc:x}/{n:x}")
                used.add(pc)
            for r in list(regs):
                if r not in ("rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"):
                    del regs[r]
            continue
        move = i.mnemonic in ("lea", "mov", "movdqa", "movdqu", "movups", "movaps")
        if move:
            dst, src = ops
            v = address(src) if i.mnemonic == "lea" else value(src)
        for r in i.regs_access()[1]:
            name = i.reg_name(r)
            regs.pop(name, None)
            if name.startswith("e"):
                regs.pop("r"+name[1:], None)
            if name.startswith("r") and name.endswith(("d", "w", "b")) and name[1:-1].isdigit():
                regs.pop(name[:-1], None)
            if name in ("al", "bl", "cl", "dl", "ax", "bx", "cx", "dx"):
                regs.pop("r"+name[0]+"x", None)
            if name in ("sil", "dil", "bpl", "si", "di", "bp"):
                regs.pop("r"+name[:2], None)
        if move:
            if dst.type == cs.CS_OP_REG:
                regs[i.reg_name(dst.reg)] = v
            else:
                vals = v if isinstance(v, list) else [None]*dst.size
                if isinstance(v, tuple):
                    vals[0] = ("pointer", v)
                store(address(dst), vals)
            if (isinstance(v, list) and any(x is not None for x in v)) or isinstance(v, tuple) or v == "memcpy":
                used.add(pc)
        elif ops and ops[0].type == cs.CS_OP_MEM and ops[0].access & cs.CS_AC_WRITE:
            store(address(ops[0]), [None]*ops[0].size)
    dest = (regs["rdi"] if incoming is None else
            ("out", result_offset) if outgoing is None else plus(regs["rdx"], outgoing))
    got = read(dest, size)
    assert got == list(range(size)), (hex(start), hex(end), dest,
                                      next(k for k, v in enumerate(got) if k != v))
    report.append(f"ORIGINS {start:x}..{end:x} {origin[0]}+{origin[1]:#x} -> "
                  f"{dest[0]}+{dest[1]:#x} {size:#x} bytes in order"
                  + (" memcpy(site/size) " + ",".join(copies) if copies else " moves"))

# Method, registration, adapter, callback, outer poll, future table load,
# indirect call, result on stack, handler, handler's store call and result,
# return copy end, required success waypoint, outer builder call.
READERS = (
    ("TransactionByHash", 0x2a0630b, 0x2d02860, 0x2dd5900, 0x2d0b590, 0x2d0b88a,
     0x2d0b8a3, 0xf0, 0x2a267a0, 0x2a26b6e, 0xf0, 0x2a26c66, 0x2d0b9ef, 0x2d0bb03),
    ("TransactionByBlockNumberAndIndex", 0x2a062d5, 0x2d03120, 0x2dd5670, 0x2d07e10, 0x2d0812a,
     0x2d08143, 0xc0, 0x2a29d30, 0x2a29fa9, 0xa0, 0x2a2a035, 0x2d08282, 0x2d08393),
    ("TransactionByBlockHashAndIndex", 0x2a0629f, 0x2d02be0, 0x2dd5e90, 0x2d0ab90, 0x2d0aefd,
     0x2d0af16, 0x110, 0x2a29760, 0x2a29b57, 0xe0, 0x2a29c4f, 0x2d0b055, 0x2d0b164),
    ("BlockByHash", 0x2a060ef, 0x2d02e80, 0x2dd6320, 0x2d04540, 0x2d04924,
     0x2d0493d, 0x190, 0x2a23350, 0x2a2372a, 0xf0, 0x2a237f0, 0x2d04a54, 0x2d04be8),
    ("BlockByNumber", 0x2a06125, 0x2d02b00, 0x2dd5580, 0x2d058b0, 0x2d05c0c,
     0x2d05c25, 0x140, 0x2a24880, 0x2a24ac8, 0xa0, 0x2a24b3a, 0x2d05d37, 0x2d05ec0),
    ("SystemTxsByBlockNumber", 0x2a06485, 0x2d02940, 0x2dd6230, 0x2d05000, 0x2d05299,
     0x2d052b3, 0x180, 0x2a288e0, 0x2a28b2e, 0x20, 0x2a28bd5, 0x2d053a1, 0x2d054c7),
    ("SystemTxsByBlockHash", 0x2a0644f, 0x2d025c0, 0x2dd5b70, 0x2d0dfd0, 0x2d0e2d3,
     0x2d0e2e9, 0x1b0, 0x2a28300, 0x2a286da, 0x48, 0x2a2880a, 0x2d0e3d4, 0x2d0e4f7),
)
# Store, builder, builder's serializer call, serializer, live size, builder prefix.
SHAPES = {
    "Transaction": (0x2a0c920, 0x22d5be0, 0x22d5d81, 0x260bf60, 0x230, 0),
    "Block":       (0x2a0b330, 0x22d0ca0, 0x22d0e31, 0x260aba0, 0x3c0, 16),
    "SystemTxs":   (0x2a0b970, 0x22d84e0, 0x22d866e, 0x260afa0, 32, 16),
}


def pair(pc, src, tag, target):
    p = expect(pc, "movdqa xmm0, xmmword ptr " + src)
    assert ro(ref(p, "pcmpeqb xmm0, xmmword ptr "), 16) == struct.pack("<QQ", tag, 0)
    seq(p+code[p].size, "pmovmskb eax, xmm0", "cmp eax, 0xffff", f"jne {target:#x}")


def sret(site, offset):
    # Verify the incoming result address immediately before the call.
    pc, = [x for x in range(site-24, site) if x in code and
           asm(code[x]) == f"lea rdi, [rsp + {offset:#x}]"]
    used.add(pc)
    assert all(cs.x86.X86_REG_RDI not in code[x].regs_access()[1]
               for x in path(pc+code[pc].size, site))


def readers():
    for (method, reg, adapter, cb, poll, table, invoke, buf,
         handler, get, tmp, done, ok, reply) in READERS:
        store, builder, _, _, size, prefix = SHAPES[method.split("By")[0]]
        name = "eth_get" + method
        report.append(f"READER {name} poll={poll:x} handler={handler:x} store={store:x} builder={builder:x}")
        for a in (adapter, cb, poll, handler):
            load(a)
        word(reg, "rdx", name)
        expect(reg+15, f"mov ecx, {len(name):#x}")
        call(reg+20, adapter)
        slot(ref(adapter+0x68, "lea rax, ")+24, cb)
        seq(adapter+0x6f, "mov qword ptr [rsp + 0x18], rax", "mov qword ptr [rsp + 8], 1",
            "lea r8, [rsp + 8]")
        indirect(adapter+0x8e, 0x64e2198, 0x2f1bce0)
        slot(ref(cb+0x8c, "lea rdx, ")+24, poll)
        expect(cb+0x93, "mov rax, rbx")
        slot(ref(table, "lea rax, ")+24, handler)
        expect(table+7, "mov qword ptr [rbx + 0x78], rax")
        assert owner[table] == owner[invoke] == owner[reply] == poll
        assert all(cs.x86.X86_REG_RAX not in code[x].regs_access()[1]
                   for x in path(table+7, invoke))
        sret(invoke, buf)
        expect(invoke, "call qword ptr [rax + 0x18]")
        assert owner[get] == owner[done] == handler
        expect(handler+(19 if handler == 0x2a288e0 else 20), "mov r14, rdi")
        sret(get, tmp)
        call(get, store)
        expect(done, "mov al, 1")
        call(reply, builder)
        if not prefix:
            pair(get+5, f"[rsp + {tmp:#x}]", 4, {0xf0: 0x2a26bb4, 0xe0: 0x2a29b9d, 0xa0: 0x2a29fdd}[tmp])
            pair(invoke+3, f"[rsp + {buf:#x}]", 4, {0xf0: 0x2d0b8d9, 0xc0: 0x2d0817d, 0x110: 0x2d0af4c}[buf])
            xor, branch = {0xf0: (0x2d0b993, 0x2d0b9dc), 0xc0: (0x2d0822f, 0x2d08276),
                           0x110: (0x2d0b002, 0x2d0b049)}[buf]
            seq(xor-3, "mov rax, r13", "xor rax, 3",
                "or rax, qword ptr [rsp + 8]" if buf == 0xf0 else "or rax, rbp")
            expect(branch, f"jne {ok:#x}")
            expect(branch+(11 if buf == 0xf0 else 4), "mov r13d, 4")
        elif size == 32:
            seq(invoke+3, f"mov r13, qword ptr [rsp + {buf:#x}]", "cmp r13, 4")
            seq(0x2d05381 if buf == 0x180 else 0x2d0e3b4, "cmp r13d, 3", f"je {ok:#x}")
        else:
            seq(invoke+3, f"mov r14, qword ptr [rsp + {buf:#x}]", "cmp r14, 4")
            seq(ok-6, "cmp r14d, 3", f"je {ok+0x1e:#x}")
        transfer(get+5, done, size, tmp, None)
        transfer(invoke+3, reply, size, buf, prefix, ok)

    for store, builder, emit, writer, size, prefix in SHAPES.values():
        call(emit, writer)
        transfer(builder+0x14, emit, size, None, prefix)
    pair(0x22d5c40, "[r14]", 4, 0x22d5c7e)
    seq(0x22d0d04, "cmp dword ptr [r14 + 0x10], 4", "jne 0x22d0d31")
    seq(0x22d854a, "cmp dword ptr [r14 + 0x10], 3", "jne 0x22d85ae")


def writers():
    for key, null in ((0x260c0d2, 0x260c134), (0x260ad00, 0x260ad4c), (0x260b0ce, 0x260b12e)):
        seq(owner[key]+7, "mov rbx, rsi", "mov r14, rdi")
        word(key, "rdx", "result")
        seq(key+7, "mov ecx, 6", "mov rdi, rbx", "call 0x25bf160")
        word(null, "rsi", "null")
        seq(null+7, "mov edx, 4", "mov rdi, rbx", "call 0x22f2f70")
    pair(0x260c06d, "[r14]", 4, 0x260c0b5)
    pair(0x260c108, "[r14]", 3, 0x260c124)
    seq(0x260c120, "mov r14, qword ptr [r14 + 0x10]", "mov rax, qword ptr [r14]",
        "mov rcx, qword ptr [r14 + 8]", "xor rax, 2", "or rax, rcx", "jne 0x260c14f")
    seq(0x260c14f, "mov rdi, r14", "mov rsi, rbx", "call 0x22e0590")
    path(0x260c06d, 0x260c155, 0x260c0b5, 0x260c0d2, 0x260c108, 0x260c124, 0x260c14f)
    seq(0x260b0a7, "cmp dword ptr [r14], 3", "jne 0x260b149")
    seq(0x260b108, "lea rsi, [r14 + 8]", "movabs rax, 0x8000000000000000",
        "mov rcx, qword ptr [rsi]", "lea rdx, [rax + 1]", "cmp rcx, rdx",
        "jne 0x260b129", "mov rsi, qword ptr [r14 + 0x10]", "mov rcx, qword ptr [rsi]",
        "cmp rcx, rax", "jne 0x260b17e")
    seq(0x260b17e, "mov rdi, rbx", "call 0x255bc60")
    path(0x260b0a7, 0x260b181, 0x260b0ce, 0x260b108, 0x260b129, 0x260b17e)
    seq(0x260acad, "cmp dword ptr [r14], 4", "jne 0x260ace3")
    seq(0x260ad36, "mov rax, qword ptr [r14]", "cmp rax, 3", "jne 0x260ad46",
        "mov r14, qword ptr [r14 + 8]", "mov rax, qword ptr [r14]", "cmp rax, 2", "jne 0x260ad67")
    seq(0x260ad67, "mov rdi, r14", "mov rsi, rbx", "call 0x299e250")
    path(0x260acad, 0x260ad6d, 0x260ad00, 0x260ad36, 0x260ad46, 0x260ad67)
    seq(0x299e340, "cmp dword ptr [rbx + 0x370], 2", "je 0x299e36d", "lea rcx, [rbx + 0x370]")
    word(0x299e350, "rsi", "transactions")
    seq(0x299e357, "mov rdi, rsp", "mov edx, 0xc", "call 0x25a4460")
    expect(0x25a4472, "mov rbx, rcx")
    seq(0x25a44d6, "mov rax, qword ptr [rbx]", "test rax, rax", "je 0x25a44fb",
        "cmp eax, 1", "jne 0x25a4513")
    for a, dest in ((0x25a44fb, 0x255bc60), (0x25a44e3, 0x25383b0)):
        seq(a, "add rbx, 8", "mov rdi, r14", "mov rsi, rbx", "pop rbx", "pop r12",
            "pop r13", "pop r14", "pop r15", f"jmp {dest:#x}")
    seq(0x255bc68, "mov rbx, rdi", "mov r14, qword ptr [rsi + 8]", "mov r15, qword ptr [rsi + 0x10]")
    seq(0x255bc8d, "test r15, r15", "je 0x255bcfa", "mov rdi, r14", "mov rsi, rbx", "call 0x22e0590")
    seq(0x255bca2, "imul r12, r15, 0x230", "add r14, 0x230", "add r12, -0x230")
    seq(0x255bcc0, "test r12, r12", "je 0x255bcfa")
    seq(0x255bcda, "mov rdi, r14", "mov rsi, rbx", "call 0x22e0590",
        "add r14, 0x230", "add r12, -0x230", "test rax, rax", "je 0x255bcc0")


def memcpy(pc):
    assert ref(pc, "call qword ptr ") == MEMCPY


def projections():
    # A selected hit in each handler, after any lookup and selector checks.
    seq(0x2a26ada, "cmp byte ptr [rsp + 0xb8], 0", "je 0x2a26ba9")
    seq(0x2a26ae8, "mov rax, qword ptr [rsp + 0xc0]", "mov rcx, qword ptr [rsp + 0xc8]")
    expect(0x2a26b1e, "mov qword ptr [rbx + 0xb0], rax")
    expect(0x2a26b2c, "mov qword ptr [rbx + 0xc0], rcx")
    path(0x2a26ae8, 0x2a26b6e)
    expect(0x2a26a2f, "lea r15, [rbx + 0xa8]")
    expect(0x2a26b6b, "mov rsi, r15")
    expect(0x2a29a00, "lea r15, [rbx + 0xb0]")
    expect(0x2a29b14, "mov qword ptr [rbx + 0xc8], rbp")
    expect(0x2a29b54, "mov rsi, r15")
    expect(0x2a29f68, "mov qword ptr [rbx + 0xb8], rbp")
    expect(0x2a29f9a, "lea rsi, [rbx + 0xa0]")
    seq(0x2a0c952, "mov rax, qword ptr [rbx + 0x18]", "mov qword ptr [rbx + 0x28], rax")
    expect(0x2a236ef, "mov byte ptr [rbx + 0x1d0], al")
    expect(0x2a2371b, "lea rsi, [rbx + 0xb8]")
    expect(0x2a24a92, "mov byte ptr [rbx + 0x1b0], bpl")
    expect(0x2a24ab9, "lea rsi, [rbx + 0x98]")
    expect(0x2a0b376, "movzx eax, byte ptr [rbx + 0x118]")
    call(0x25383e8, 0x298c550)
    call(0x2538430, 0x298c550)
    for site in (0x2a0c9d6, 0x2a0b3fa, 0x2a0ba32):
        call(site, 0x2a0bf50)
    seq(0x2a0ca86, "cmp r15d, 3", "jne 0x2a0cb11")
    seq(0x2a0cb8e, "cmp r15, 2", "jne 0x2a0cbb1")
    expect(0x2a0c934, "mov r14, rdi")
    seq(0x2a0cd5d, "mov rdx, qword ptr [rbx + 0x28]", "lea rdi, [rsp + 0x870]", "lea rsi, [rsp + 0x490]")
    indirect(0x2a0cd71, 0x64e2250, 0x171fb30)
    transfer(0x2a0cd77, 0x2a0cd8d, 0x230, 0x870, None)
    seq(0x171fb41, "mov r14, rdx", "mov rbx, rdi")
    seq(0x171fc5d, "cmp r14, rbp", "mov r13, rbp", "cmovb r13, r14", "imul r15, r13, 0x150", "add r15, rdi")
    seq(0x171fc9a, "cmp r14, rbp", "ja 0x171fcfa", "jae 0x171fcfa")
    path(0x171fcfa, 0x171fd85)
    seq(0x171fd85, "mov qword ptr [rbx + 8], 0", "mov qword ptr [rbx], 2")
    expect(0x171fcad, "mov r12, qword ptr [r15]")
    pair(0x171fcda, "[rsp + 0xa0]", 5, 0x171fda9)
    expect(0x171fda9, "mov qword ptr [rsp + 0x170], r12")
    seq(0x171fe7a, "cmp byte ptr [rsp + 0x2c0], 1", "jne 0x171ff45")
    expect(0x1720012, "mov rax, qword ptr [rsp + 0x170]")
    seq(0x1720192, "lea rsi, [rsp + 0x2c0]", "lea rdx, [rsp + 0xe8]", "mov rdi, rbx",
        "call 0x16ef450", "jmp 0x171fd94")

    expect(0x2a0b353, "mov r14, rdi")
    seq(0x2a0b59a, "cmp r15, 2", "jne 0x2a0b5b1")
    expect(0x2a0b37d, "mov byte ptr [rbx + 0x12b], al")
    seq(0x2a0b76d, "movzx edx, byte ptr [rbx + 0x12b]", "lea rdi, [rsp + 0x80]", "lea rsi, [rsp + 0xcd8]")
    indirect(0x2a0b784, 0x64e2258, 0x1720370)
    seq(0x2a0b78a, "cmp dword ptr [rsp + 0x80], 2", "jne 0x2a0b7e2")
    transfer(0x2a0b78a, 0x2a0b813, 0x3c0, 0x80, None, 0x2a0b7e2)
    seq(0x1720390, "mov ebx, edx", "mov qword ptr [rsp + 0x58], rdi")
    expect(0x172040e, "mov dword ptr [rsp], ebx")
    seq(0x1720713, "cmp byte ptr [rsp], 0", "je 0x172079e")
    path(0x172079e, 0x1720c85)
    path(0x172071d, 0x1720aa7, 0x172083a, 0x1720902, 0x1720928, 0x1720a6c)
    expect(0x1720928, "mov rcx, qword ptr [rbp - 0x150]")
    expect(0x172092f, "mov qword ptr [rsp + 0x10], rcx")
    seq(0x172096f, "mov rax, qword ptr [rsp + 0x10]", "mov qword ptr [rsp + 0x8f0], rax")
    expect(0x1720a6c, "mov rax, qword ptr [rsp + 0x8f0]")
    seq(0x1720be4, "mov rdi, r15", "lea rsi, [rsp + 0x200]", "lea rdx, [rsp + 0x178]", "call 0x16ef450")
    expect(0x1720c06, "jne 0x17208c0")
    expect(0x1720c17, "jmp 0x17208c0")
    assert ref(0x17208ab, "mov r14, qword ptr ") == MEMCPY
    seq(0x17208c0, "imul rdi, r13, 0x230", "add rdi, qword ptr [rsp + 0x28]",
        "mov edx, 0x230", "mov rsi, r15", "call r14", "inc r13",
        "mov qword ptr [rsp + 0x30], r13", "add rbp, 0x150")
    path(0x17208df, 0x1720ead, 0x1720e69)
    seq(0x1720e93, "movups xmm0, xmmword ptr [rsp + 0x20]", "movups xmmword ptr [rsp + 0xd8], xmm0",
        "mov rax, qword ptr [rsp + 0x30]", "mov qword ptr [rsp + 0xe8], rax", "mov qword ptr [rsp + 0xd0], 0")
    expect(0x1720c85, "mov qword ptr [rsp + 0xd0], 1")
    seq(0x1721017, "movups xmm0, xmmword ptr [rsp + 0xd0]", "movups xmm1, xmmword ptr [rsp + 0xe0]",
        "movups xmmword ptr [rsp + 0x10c0], xmm1", "movups xmmword ptr [rsp + 0x10b0], xmm0",
        "lea r14, [rsp + 0xd40]", "lea rsi, [rsp + 0x200]")
    assert ref(0x1721047, "mov r15, qword ptr ") == MEMCPY
    seq(0x172104e, "mov edx, 0x370", "mov rdi, r14", "call r15", "mov edx, 0x390",
        "mov r12, qword ptr [rsp + 0x58]", "mov rdi, r12", "mov rsi, r14", "call r15")
    expect(0x299e25a, "mov rbx, rdi")

    expect(0x2a0b990, "mov r14, rdi")
    seq(0x2a0bae4, "cmp r15d, 3", "jne 0x2a0bb56")
    seq(0x2a0bbdd, "cmp r15, 2", "jne 0x2a0bbf7")
    sret(0x2a0bdc8, 0x878)
    call(0x2a0bdc8, 0x232dff0)
    expect(0x2a0bde7, "mov qword ptr [rsp + 8], 3")
    transfer(0x2a0bdcd, 0x2a0be26, 24, 0x878, None, 0x2a0bde7, result_offset=8)
    expect(0x232e00a, "mov r14, rdi")
    expect(0x232e023, "mov qword ptr [rsp + 0x78], r14")
    expect(0x232e46e, "mov rax, qword ptr [rsp + 0x190]")
    seq(0x232e5d0, "mov rdi, r12", "lea rsi, [rsp + 0x2e0]", "lea rdx, [rsp + 0x108]", "call 0x16ef450")
    assert ref(0x232e0cd, "mov r15, qword ptr ") == MEMCPY
    seq(0x232e5ff, "imul rdi, rbp, 0x230", "add rdi, qword ptr [rsp + 0x10]", "mov edx, 0x230",
        "mov rsi, r12", "call r15", "inc rbp", "mov qword ptr [rsp + 0x18], rbp")
    seq(0x232e666, "mov rax, qword ptr [rsp + 0x18]", "mov r14, qword ptr [rsp + 0x78]",
        "mov qword ptr [r14 + 0x10], rax", "movdqu xmm0, xmmword ptr [rsp + 8]", "movdqu xmmword ptr [r14], xmm0")
    seq(0x16ef460, "mov r14, rsi", "mov rbx, rdi")
    seq(0x16ef582, "lea rdi, [rbx + 0x50]", "mov edx, 0x1b0", "mov rsi, r14")
    memcpy(0x16ef58e)
    seq(0x16ef5cb, "mov qword ptr [rbx + 8], 0", "mov qword ptr [rbx], 1")


def table(pc, addr, base="rcx", index="rax"):
    assert ref(pc, f"lea {base}, ") == addr
    seq(pc+7, f"movsxd {index}, dword ptr [{base} + {index}*4]", f"add {index}, {base}", f"jmp {index}")
    values = tuple(addr+x for x in struct.unpack("<5i", ro(addr, 20)))
    assert all(owner[v] == owner[pc] for v in values)
    return values


def tagged():
    # All three projections select identical internal tags. The 4844 case
    # takes the below-three branch in both normalizations.
    tags = (3, 4, 5, 2, 7)
    for pc, addr, off, join, stores in (
        (0x1720041, 0x47ed18, 0x2c0, 0x1720192, (0x1720064, 0x1720186, 0x17200ac, 0x1720146, 0x1720088)),
        (0x1720a99, 0x47ed2c, 0x200, 0x1720be0, (0x1720abc, 0x1720bc6, 0x1720b04, 0x1720b8a, 0x1720ae0)),
        (0x232e496, 0x5ea76c, 0x2e0, 0x232e5d0, (0x232e4be, 0x232e5be, 0x232e510, 0x232e57e, 0x232e4e7)),
    ):
        for arm, tag, site in zip(table(pc, addr), tags, stores):
            path(arm, join, site)
            expect(site, f"mov qword ptr [rsp + {off:#x}], {tag}")
    seq(0x22e05a6, "mov r14, rdi", "lea rsi, [rdi + 0x50]")
    seq(0x22e05c9, "lea rdi, [rsp + 0x90]", "call 0x22b32a0")
    seq(0x22e06b0, "mov rbx, qword ptr [rsp + 0x90]", "lea rsi, [rsp + 0x98]",
        "lea rdi, [rsp + 0x2b0]", "mov edx, 0x188")
    memcpy(0x22e06cd)
    seq(0x22e0728, "lea rdi, [rsp + 0xc8]", "lea rsi, [rsp + 0x2b0]", "mov edx, 0x188")
    memcpy(0x22e073d)
    expect(0x22e074b, "mov qword ptr [rsp + 0xc0], rbx")
    seq(0x22e0801, "lea rdi, [rsp + 0x90]", "mov rsi, qword ptr [rsp + 0x38]", "call 0x299df00")
    path(0x22e0590, 0x22e080e, 0x22e05d1, 0x22e06b0, 0x22e0728, 0x22e074b)
    expect(0x299df0a, "mov rbx, rdi")
    seq(0x299df35, "lea rdi, [rbx + 0x30]", "mov rsi, rsp", "call 0x22d9da0")
    seq(0x22d9db4, "mov rsi, rdi", "lea rdi, [rsp + 0x140]", "call 0x22b32a0",
        "mov rax, qword ptr [rsp + 0x140]", "sub rax, 3", "mov r14d, 3", "cmovb rax, r14")
    seq(0x22b32b1, "mov rax, qword ptr [rsi]", "mov rcx, rax", "sub rcx, 3", "mov edx, 3",
        "cmovae rdx, rcx", "mov rbx, rdi")
    clones = table(0x22b32c7, 0x5e939c, index="rdx")
    first = table(0x22d9dda, 0x5e95f8)
    second = table(0x22d9e32, 0x5e960c)
    for k, tag in enumerate(tags):
        index = tag-3 if tag >= 3 else 3
        assert index == k
        if tag == 2:
            seq(clones[k], "cmp eax, 2", "mov r12, rsi", "jne 0x22b3365")
            expect(0x22b333b, "mov qword ptr [rsp + 0xb0], 2")
            path(0x22b332a, 0x22b3747, 0x22b333b, 0x22b36cd, 0x22b36ec, 0x22b3744)
            seq(0x22b36cd, "lea r14, [rsp + 0x1d0]", "lea rsi, [rsp + 0xb0]")
            assert ref(0x22b36dd, "mov r15, qword ptr ") == MEMCPY
            seq(0x22b36e4, "mov edx, 0x120", "mov rdi, r14", "call r15")
            seq(0x22b3739, "mov edx, 0x190", "mov rdi, rbx", "mov rsi, r14", "call r15")
            seq(first[k], "lea rdi, [rsp + 0x2d0]", "lea rsi, [rsp + 0x140]", "mov edx, 0x190")
            memcpy(0x22d9f07)
            seq(0x22d9f0d, "mov rax, qword ptr [rsp + 0x2d0]", "cmp rax, 8", "jne 0x22da028")
            seq(0x22da028, "sub rax, 3", "mov ecx, 3", "cmovae rcx, rax")
            assert table(0x22da035, 0x5e960c, "rax", "rcx") == second
        else:
            expect(clones[k]+13, f"mov qword ptr [rbx], {tag}")
            dest = (0x22d9e32, 0x22da018, 0x22d9ee2, None, 0x22d9e8a)[k]
            expect(first[k]+28, f"mov qword ptr [rsp + 0x2d0], {tag}")
            seq(dest-13, f"mov eax, {tag}", "sub rax, 3", "cmovb rax, r14")
            assert table(dest, 0x5e960c) == second
            path(first[k], dest, first[k]+28)
        type_pc = (0x22da09e, 0x22da4c5, 0x22da283, 0x22da3bf, 0x22da18a)[k]
        dispatch = (0x22da0c9, 0x22da4e5, 0x22da2a3, 0x22da3df, 0x22da1aa)[k]
        writer = (0x2988400, 0x298a150, 0x2989880, 0x2989ad0, 0x2989610)[k]
        word(type_pc, "rax", f"0x{k}")
        path(second[k], dispatch, type_pc)
        call(dispatch, writer)
        report.append(f"TYPE {k} -> internal {tag} -> clone {clones[k]:x} -> "
                      f"{first[k]:x} -> {second[k]:x} -> {writer:x}")

    # Check formatter targets and key grouping only, not quantity encoding.
    seq(0x22da314, "lea rax, [rsp + 0x2d0]", "mov qword ptr [rsp + 8], rax", "mov qword ptr [rsp], 3")
    seq(0x22da348, "lea r15, [rsp + 0x140]", "mov rsi, rsp", "mov edx, 0x120", "mov rdi, r15")
    memcpy(0x22da35b)
    seq(0x22da3d9, "mov rsi, rsp", "mov rdi, r15", "call 0x2989ad0")
    seq(0x2989af4, "mov rcx, qword ptr [rbx]", "mov r14, rbx", "cmp rcx, 3", "jne 0x2989b07",
        "mov r14, qword ptr [rbx + 8]", "mov rcx, qword ptr [r14]", "cmp rcx, 2", "jne 0x2989b43")
    expect(0x2989b35, "je 0x2989d35")
    for start, cap, tip, dest in ((0x2989880, 0x2989948, 0x2989975, 0x250e8f0),
                                  (0x2989d35, 0x2989da3, 0x2989dd0, 0x262d460),
                                  (0x2989610, 0x29896db, 0x2989708, 0x250e8f0)):
        delta = 17 if dest == 0x262d460 else 22
        path(start, tip+delta, cap, cap+delta, tip)
        for pc, key in ((cap, "maxFeePerGas"), (tip, "maxPriorityFeePerGas")):
            word(pc, "rsi", key)
            seq(pc+delta-5, f"mov edx, {len(key):#x}", f"call {dest:#x}")
    for entry in (0x2988400, 0x298a150):
        for pc in range(entry, extents[entry][0]):
            if pc in code and any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                                  for op in code[pc].operands):
                assert rip(pc) not in (0x6018e8, 0x6018f4)


def formatters():
    # Two distinct field wrappers construct the same formatter argument.
    for start, site in ((0x250e911, 0x250e998), (0x262d479, 0x262d502)):
        seq(start, "mov r14, rcx", "mov r15, rdx", "mov r12, rsi")
        seq(site-0x51, "mov rdi, rbx", "mov rdx, r12", "mov rcx, r15", "call 0x25bf160")
        seq(site-0x21, "mov rax, qword ptr [r14]", "movaps xmm0, xmmword ptr [rax]",
            "movups xmmword ptr [rsp + 0x18], xmm0", "mov qword ptr [rsp + 0xa8], 0",
            "lea rax, [rsp + 0x18]", "mov qword ptr [rsp + 8], rax")
        assert ref(site, "lea rax, ") == 0x29fcf00
        expect(site+7, "mov qword ptr [rsp + 0x10], rax")
        assert ref(site+12, "lea rsi, ") == 0x644a7e0
        assert ro(ref(site+19, "lea rdx, "), 6) == bytes.fromhex("c12000806000")
        seq(site+26, "lea rdi, [rsp + 0x28]", "lea rcx, [rsp + 8]")
        indirect(site+36, 0x64df6f0, 0x1680500)
        seq(site+46, "mov rcx, qword ptr [rsp + 0xa8]", "lea rdx, [rsp + 0x28]",
            "mov rdi, rbx", "call 0x25bf160")
        path(start, site+62, site-0x48, site, site+36)
    seq(0x1680511, "mov rbx, rcx", "mov r13, rdx")
    expect(0x168053c, "mov qword ptr [rbp - 0x30], 0")
    expect(0x16805f6, "mov r15, qword ptr [rbp - 0x30]")
    seq(0x1680640, "mov rax, r15", "shl rax, 4")
    seq(0x168065e, "mov rdi, qword ptr [rbx + rax]", "lea rsi, [rbp - 0x48]",
        "call qword ptr [rbx + rax + 8]")
    path(0x1680511, 0x1680666, 0x168053c, 0x16805dc, 0x16805e5, 0x16805f6, 0x168061e, 0x1680640)
    word(0x25bf177, "rsi", '"')
    seq(0x25bf17e, "mov edx, 1", "call 0x22f2f70")

for entry in (0x2a05f60, 0x299e250, 0x25a4460, 0x255bc60, 0x25383b0, 0x171fb30, 0x1720370,
              0x232dff0, 0x16ef450, 0x22e0590, 0x299df00, 0x22d9da0, 0x22b32a0, 0x2988400,
              0x298a150, 0x2989880, 0x2989ad0, 0x2989610, 0x250e8f0, 0x262d460):
    load(entry)
for store, builder, emit, writer, size, prefix in SHAPES.values():
    for entry in (store, builder, writer):
        load(entry)
for entry in (0x2a0bf50, 0x298c550, 0x29fcf00, 0x1680500, 0x25bf160):
    load(entry)
report = []


def check():
    report.clear()
    readers()
    writers()
    projections()
    tagged()
    formatters()


check()
baseline = report.copy()
original_slots = slots.copy()
print("RELA 64df508 R_X86_64_GLOB_DAT dynsym[7] memcpy")
for addr, dest in sorted(slots.items()):
    print(f"RELA {addr:x} R_X86_64_RELATIVE {dest:x}")
for addr, raw in sorted(literals.items()):
    print(f"DATA {addr:x} {raw.hex()} {raw!r}")
for entry, (end, f, cie, digest) in sorted(extents.items()):
    print(f"FDE {f:x} CIE {cie:x} {entry:x}..{end:x} SHA256 {digest}")
    for pc in sorted(x for x in used if owner[x] == entry):
        i = code[pc]
        print(f"  {pc:x} {i.bytes.hex()} {asm(i)}")
print(*baseline, sep="\n")

# Perturb only the local decoded instruction view, retaining instruction width.
controls = (
    (readers, 0x2a0631f, 1, 1, "transaction registration"),
    (readers, 0x2d0aefd, 3, 8, "indexed table"),
    (readers, 0x2a29fed, 1, 0x10, "shortened transaction copy"),
    (readers, 0x2d0b946, 1, 8, "shortened transaction tail"),
    (readers, 0x2d0822f, -1, 1, "index error pair"),
    (readers, 0x2d0b164, 1, 1, "indexed builder"),
    (readers, 0x2d05e7a, 1, 0x80, "shortened block tail"),
    (readers, 0x2d0e49d, 4, 8, "shifted list length"),
    (readers, 0x22d5d2e, 1, 0x10, "shortened wrapper copy"),
    (writers, 0x260c132, 0, 1, "null polarity"),
    (writers, 0x260c155, 1, 1, "ordinary writer"),
    (writers, 0x260b181, 1, 1, "system array"),
    (writers, 0x25a44dc, 0, 1, "block view polarity"),
    (writers, 0x255bca9, 3, 0x10, "array stride"),
    (writers, 0x255bce0, 1, 1, "later element"),
    (projections, 0x2a0cd71, 2, 8, "projection slot"),
    (projections, 0x16ef582, -1, 0x10, "payload offset"),
    (tagged, 0x17200ac, -4, 1, "type 2 tag"),
    (tagged, 0x1720a99, 3, 4, "block jump table"),
    (tagged, 0x299df35, -1, 8, "inner offset"),
    (tagged, 0x2989b0b, 0, 1, "type 3 selector"),
    (tagged, 0x2989719, 1, 1, "type 4 priority key length"),
    (formatters, 0x250e998, 3, 1, "type 2/4 formatter"),
    (formatters, 0x262d526, 2, 8, "type 3 format slot"),
)
for test, pc, byte, mask, name in controls:
    original = code[pc]
    raw = bytearray(original.bytes)
    raw[byte] ^= mask
    mutant, = md.disasm(bytes(raw), pc)
    assert mutant.size == original.size and asm(original) != asm(mutant)
    code[pc] = mutant
    try:
        test()
    except AssertionError:
        print(f"REJECT {name} {pc:x} {original.bytes.hex()} -> {raw.hex()} {asm(mutant)}")
    else:
        raise RuntimeError(f"undetected mutation {name}")
    finally:
        code[pc] = original
check()
assert baseline == report and slots == original_slots
print(json.dumps(dict(readers=len(READERS), fdes=len(extents), relative_slots=len(slots),
                      typed_rows=5, copy_paths=sum(s.startswith("ORIGINS") for s in report),
                      controls_rejected=len(controls), controls=len(controls), restored="PASS"),
                 sort_keys=True))

