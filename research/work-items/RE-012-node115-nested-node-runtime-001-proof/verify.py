"""Static scalar replay only. Run from repository root with Python 3.12."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == digest
print(digest, "capstone", cs.__version__)
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in header}
ranges = {r["start"]: r["end"] for r in records if (r["start"], r["fde"]) in indexed}
sec = {s["name"]: s for s in sections}


def read(name, va, size):
    s = sec[name]
    delta = va - s["address"]
    assert 0 <= delta <= delta + size <= s["size"]
    pos = s["offset"] + delta
    return data[pos:pos+size]


rela = sec[".rela.dyn"]
slots = {va: value for va, kind, value in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if kind == 8}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
for start, end in [(0x5a82670, 0x5a89535), (0x1680e80, 0x1680eac),
                   (0x5c826c0, 0x5c826dd), (0x5c78380, 0x5c78389),
                   (0x5c812d0, 0x5c8136a), (0x5c9b316, 0x5c9b4f2),
                   (0x5ca61f0, 0x5ca61f8)]:
    assert ranges[start] == end
    raw = read(".text", start, end-start)
    ins = list(decoder.disasm(raw, start))
    assert sum(i.size for i in ins) == len(raw)
    print(f"FDE {start:x}..{end:x}", len(ins), hashlib.sha256(raw).hexdigest())
    code.update((i.address, i) for i in ins)

MASK = (1 << 64) - 1
aliases = dict(al="rax", dl="rdx", sil="rsi", esi="rsi", ecx="rcx", r8d="r8")
calls = [0x1680e80, 0x5c826c0, 0x5c78380, 0x5c812d0, 0x5c9b316]


def replay(first, target, trace=False):
    # Synthetic addresses above the image, with uninitialized reads rejected.
    r = dict(rbx=0, rsi=0, r14=1 << 38, r15=1 << 39, rbp=0, rsp=1 << 40)
    mem = {}
    path = []

    def store(addr, n, value):
        mem.update(enumerate(value.to_bytes(n, "little"), addr))

    def load(addr, n):
        return int.from_bytes(bytes(mem[addr+j] for j in range(n)), "little")

    def address(o):
        m = o.mem
        assert not m.index and not m.segment
        return r[i.reg_name(m.base)] + m.disp

    def value(o):
        if o.type == cs.CS_OP_IMM:
            return o.imm
        if o.type == cs.CS_OP_REG:
            name = i.reg_name(o.reg)
            return r[aliases.get(name, name)] % (1 << (8*o.size))
        assert o.type == cs.CS_OP_MEM
        return load(address(o), o.size)

    def write(o, x):
        if o.type == cs.CS_OP_MEM:
            store(address(o), o.size, x)
        else:
            assert o.type == cs.CS_OP_REG
            name = i.reg_name(o.reg)
            key = aliases.get(name, name)
            if o.size == 1:
                x |= r[key] & ~255
            r[key] = x

    store(r["r14"], 8, first)
    store(r["r15"], 8, target)
    pc = 0x5a88391
    for _ in range(100):
        if pc == 0x5a883b4:
            assert not path
            return False
        if pc == calls[-1]:
            assert path == calls
            vt, loc = r["rsi"], r["rdx"]
            assert (vt, loc, r["rcx"], r["r8"]) == (0x64c3188, 0x64b92e8, 1, 0)
            size, line, col = struct.unpack("<QII", read(".data.rel.ro", loc+8, 16))
            source = read(".rodata", slots[loc], size)
            assert (source, line, col) == (b"node/src/nv_stream.rs", 412, 17)
            table = struct.unpack("<3Q", read(".data.rel.ro", vt, 24))
            methods = [slots[vt+j] for j in range(24, 56, 8)]
            assert table == (0, 16, 8)
            assert methods == [0x5ca75c0, 0x5ca6200, 0x5ca61e0, 0x5ca61f0]
            if trace:
                print("hook", hex(pc), source, line, col, "flags", r["rcx"], r["r8"])
                print("vtable", hex(vt), table, *map(hex, methods))
            # Separate projection of as_str on the supplied payload.
            pc = methods[-1]
        i = code[pc]
        if trace:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        pc = r["rip"] = pc + i.size
        op, a = i.mnemonic, i.operands
        if op in ("mov", "movzx", "movups"):
            write(a[0], value(a[1]))
        elif op == "lea":
            write(a[0], address(a[1]))
        elif op in ("sub", "cmp"):
            x, y = map(value, a)
            ae = int(x >= y)
            if op == "sub":
                write(a[0], (x-y) & MASK)
        elif op == "setae":
            write(a[0], ae)
        elif op == "test":
            nonzero = value(a[0]) & value(a[1])
        elif op == "jne":
            if nonzero:
                pc = value(a[0])
        elif op == "shl":
            write(a[0], (value(a[0]) << value(a[1])) & MASK)
        elif op == "shr":
            write(a[0], value(a[0]) >> value(a[1]))
        elif op == "push":
            x = value(a[0])
            r["rsp"] -= 8
            store(r["rsp"], 8, x)
        elif op == "call":
            r["rsp"] -= 8
            store(r["rsp"], 8, pc)
            pc = slots[address(a[0])] if a[0].type == cs.CS_OP_MEM else value(a[0])
            path.append(pc)
            assert path == calls[:len(path)], "call chain"
        elif op == "ret":
            assert i.address == 0x5ca61f7 and path == calls
            msg = read(".rodata", r["rax"], r["rdx"])
            assert msg == b"too many blocks to request", "payload length/content"
            assert r["rax"] + r["rdx"] == 0x93bb28
            if trace:
                print("as_str", hex(r["rax"]), r["rdx"], msg)
            return True
        else:
            raise AssertionError(op)
    raise AssertionError("step limit")


for lo, hi, cold in [(121, 30122, True), (121, 30121, False), (121, 120, False),
                     (MASK, MASK, False), (MASK-30001, MASK, True), (1, MASK, True)]:
    assert replay(lo, hi, lo == 121 and cold) == cold
    print("first", lo, "target", hi, "span_exit", cold)

# Change the actual immediate and handler shift in independent decoded copies.
for va, old, new in [(0x5a88d2a, "be35000000", "be37000000"),
                     (0x5c8131d, "48d1e8", "48d1e0")]:
    original = code[va]
    assert original.bytes.hex() == old
    mutant, = decoder.disasm(bytes.fromhex(new), va)
    assert mutant.size == original.size
    code[va] = mutant
    try:
        replay(121, 30122)
    except AssertionError as error:
        assert str(error) == "payload length/content"
        print("rejected", hex(va), old, new, str(error))
    else:
        raise AssertionError("mutant escaped")
    finally:
        code[va] = original
