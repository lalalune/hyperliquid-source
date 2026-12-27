"""MIT. Static #115 field projection checks. Run with python3 -I from repo root."""
import contextlib
import io
import hashlib
import mmap
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__ or sys.argv[1:] not in ([], ["baseline"]):
    raise SystemExit("use python3 -I proof.py [baseline]")

sha = lambda x: hashlib.sha256(x).hexdigest()
with open("artifacts/node/115/hl-node", "rb") as f:
    b = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(b) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(b), "Capstone", capstone.__version__)
target = 0x3c10000
if sys.argv[1:]:
    raw = b[target-4096:target-4096+4750]
    print("target", sha(raw))
    for suffix, count in (("/bodies.bin", 234), ("-relocations-final/placed.bin", 0)):
        path = Path("research/work-items/RE-004-i3913-fees-spot-volume" + suffix)
        body = path.read_bytes()
        diff = sum(x != y for x, y in zip(raw, body, strict=True))
        print(path, sha(body), "raw unequal", diff, "/", len(raw))
        assert diff == count
    sys.exit()

elf = ELFFile(b)
rel = elf.get_section_by_name(".rela.dyn")
slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", rel.data())}
assert slots[0x64e5b60] == (8, target)
info, addend = slots[0x64df508]
assert info & 0xffffffff == 6 and not addend
assert elf.get_section(rel["sh_link"]).get_symbol(info >> 32).name == "memcpy"
print("RELA 64df508 memcpy, 64e5b60 RELATIVE 3c10000")
hdr = 0xb9ea40
assert b[hdr:hdr+4].hex() == "011b033b"
count, = struct.unpack_from("<I", b, hdr+8)
fde = dict(struct.iter_unpack("<ii", b[hdr+12:hdr+12+8*count]))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
code = {}
drivers = [(0x241a3c0, 0x241a434, 0x241abca),
           (0x593be40, 0x593beac, 0x593c633),
           (0x593cad0, 0x593cb3c, 0x593d2c3)]
for start in [target, 0x1ac8460, 0x332c430, 0x197a6c0, 0x31b5450,
              0x5480950, 0x5481900, 0x56795d0, 0x5674790, 0x22e6790,
              0x5aefeb0, 0x2a8b860] + [d[0] for d in drivers]:
    p = hdr + fde[start-hdr] + 8
    delta, size = struct.unpack_from("<iI", b, p)
    assert p + delta == start
    raw = b[start-4096:start-4096+size]
    print("FDE", hex(start), hex(start+size), sha(raw))
    for a, n, m, args in md.disasm_lite(raw, start):
        code[a] = (n, m + " " + args)
    assert a+n == start+size

def check(pc, *expected):
    for want in expected:
        n, got = code[pc]
        assert got == want, (hex(pc), got, want)
        print(f"{pc:x}", b[pc-4096:pc-4096+n].hex(), got)
        pc += n
    return pc

def rip(pc, prefix):
    n, s = code[pc]
    dest = pc+n+struct.unpack_from("<i", b, pc-4096+n-4)[0]
    check(pc, prefix + f"[rip + {dest-pc-n:#x}]")
    return dest

def descriptor(pc, label):
    slot = rip(pc, "lea rdx, ")
    kind, ptr = slots[slot]
    length, = struct.unpack_from("<Q", b, slot-8192+8)
    assert kind == 8 and b[ptr:ptr+length] == label
    print(hex(slot), hex(ptr), length, label.decode())

def copy(pc, dst, src, length):
    call = check(pc, f"lea rdi, [rsp + {dst:#x}]", f"lea rsi, [rsp + {src:#x}]",
                 f"mov edx, {length:#x}")
    assert rip(call, "call qword ptr ") == 0x64df508

def constructor(pc, child, name, parent, tmp, success, assembly):
    descriptor(name, b"struct SpotClearinghouse with 14 elements")
    descriptor(parent, b"struct Locus with 16 elements")
    regs = ["r14", "r13", "rax", "r12", "rbp"]
    check(pc, f"lea rdi, [rsp + {tmp:#x}]", "mov rsi, r15", "xor edx, edx",
          f"call {child:#x}", *[f"mov {r}, qword ptr [rsp + {tmp+i*8:#x}]"
                              for i, r in enumerate(regs)],
          "cmp r14, 2", f"jne {success:#x}")
    call = check(success, f"lea rsi, [rsp + {tmp+40:#x}]", "lea rdi, [rsp + 0x2838]",
                 "mov edx, 0x5c8", "mov qword ptr [rsp + 0x20], rax")
    assert rip(call, "call qword ptr ") == 0x64df508
    check(call+6, "mov qword ptr [rsp + 0x2818], r13", "mov rax, qword ptr [rsp + 0x20]",
          "mov qword ptr [rsp + 0x2820], rax", "mov qword ptr [rsp + 0x2828], r12",
          "mov qword ptr [rsp + 0x2830], rbp", "mov qword ptr [rsp + 0x2810], r14")
    check(assembly-32, "mov rax, qword ptr [rsp + 0x210]", "mov qword ptr [rsp + 0x35a8], rax",
          "movups xmm0, xmmword ptr [rsp + 0x200]", "movups xmmword ptr [rsp + 0x3598], xmm0")
    copy(assembly, 0x2e58, 0x2810, 40+0x5c8)
    copy(assembly+0x1b, 0x35b0, 0x2f0, 0x190)
    copy(assembly+0xa6, 0x3448, 0x1ae0, 0x150)
    copy(assembly+0x213, 0x1c98, 0x2e00, 0xa10)
    copy(assembly+0x396, 0xc70, 0x1c70, 0xba0)
    def project(x):
        assert 0x2e00 <= x < 0x3810
        return 0x1c98 + x - 0x2e00 - 0x1c70
    assert project(0x2e58) == 0x80
    assert project(0x3448) == 0x670 == 0x80+40+0x5c8
    assert project(0x3598) == 0x7c0 and project(0x35b0) == 0x7d8
    print(hex(child), "scl [0x80,0x670) next [0x670,0x7c0) ftr 0x7d8")

def first_reader():
    constructor(0x1ac8ad6, 0x197a6c0, 0x197ac86, 0x1aca1ea, 0x610, 0x1aca18f, 0x1acd3c3)

def second_reader():
    constructor(0x332dc21, 0x31b5450, 0x31b5a16, 0x332e1a1, 0x600, 0x332e146, 0x3331360)

first_reader()
second_reader()

def key(pc, name):
    n, _ = code[pc]
    addr = pc+n+struct.unpack_from("<i", b, pc-4096+n-4)[0]
    check(pc, f"lea rsi, [rip - {pc+n-addr:#x}]", "mov edx, 3")
    assert b[addr:addr+3] == name
    print(hex(addr), name.decode())

def writer(start):
    check(start+0x10, "mov r14, rsi")
    for offset in (0x2c, 0x5f):
        check(start+offset, "mov edx, 0xe")
    uses = [(a, s) for a, (_, s) in code.items() if start <= a < start+0x403
            and ("[r14" in s or s.startswith("add r14, "))]
    for a, s in uses:
        check(a, s)
    return [s for a, s in uses]

shape = writer(0x22e6790)
assert shape == writer(0x5aefeb0)
assert len(shape) == 21 and shape[0:2] == ["lea rsi, [r14 + 0x10]", "lea rdx, [r14 + 0x370]"]
assert "mov rdx, qword ptr [r14]" in shape and "lea rdx, [r14 + 0x5e0]" in shape

def child_call(pc, child):
    key(pc-0x1e, b"scl")
    check(pc, "lea rsi, [r15 + 0x80]", "mov rdi, rsp", "mov rdx, r14", f"call {child:#x}")

check(0x2a8b86e, "mov r15, rsi")
child_call(0x2a8b980, 0x22e6790)
key(0x56795f6, b"ftr")
key(0x56747ad, b"blp")
layouts = {}
for start, shift in [(0x5480950, 0), (0x5481900, 0xb70)]:
    check(start+14, "mov r15, rsi")
    check(start+0x71, "mov r15, qword ptr [r15]")
    cls, ftr = 0x7c0+shift, 0x7d8+shift
    key(start+0x190, b"cls")
    check(start+0x1ae, f"lea r8, [r15 + {cls:#x}]")
    child_call(start+0x1fe, 0x5aefeb0)
    for off, disp, helper in [(0x21d, ftr, 0x56795d0), (0x2eb, 0x670, 0x5674790)]:
        check(start+off, f"lea rdx, [r15 + {disp:#x}]", "mov rdi, rsp",
              "mov rsi, r14", f"call {helper:#x}")
    layouts[start] = (cls, 0x80, ftr, 0x90)

def driver(start, pc, call, layout):
    for a, (_, ins) in code.items():
        if start <= a < pc:
            assert not ins.startswith(("mov rsi,", "lea rsi,", "call ", "add rsi,"))
    for disp, slot in zip(layouts[layout], (0xc0, 0x28, 0x68, 0xb8), strict=True):
        pc = check(pc, f"lea rax, [rsi + {disp:#x}]", f"mov qword ptr [rsp + {slot:#x}], rax")
    # Exclude other direct stores into the saved arguments, including wide ones.
    for a, (n, _) in code.items():
        if pc <= a < call:
            i = next(md_detail.disasm(b[a-4096:a-4096+n], a))
            for op in i.operands:
                if op.type == capstone.CS_OP_MEM and op.access & capstone.CS_AC_WRITE:
                    if i.reg_name(op.mem.base) == "rsp" and not op.mem.index:
                        for slot in (0x28, 0x68):
                            assert op.mem.disp+op.size <= slot or op.mem.disp >= slot+8
    first = start == 0x241a3c0
    end = check(call-(21 if first else 20), "mov rdi, qword ptr [rsp + 0x28]",
                "lea rsi, [rsp + 0x260]", "mov edx, r15d" if first else "mov edx, ebx",
                "mov rcx, qword ptr [rsp + 0x68]")
    assert end == call and rip(call, "call qword ptr ") == 0x64e5b60
    print("driver", hex(start), "writer", hex(layout), "RDI scl RCX ftr")

md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md_detail.detail = True
for row, layout in zip(drivers, (0x5480950, 0x5481900, 0x5480950), strict=True):
    driver(*row, layout)
check(0x3c10047, "lea r15, [rdi + 0x10]")
check(0x3c1005e, "mov qword ptr [rsp], rdi")
check(0x3c10c59, "mov rbp, qword ptr [rsp]")
check(0x3c10c62, "lea rax, [rbp + 0x370]")

# Decode changed operands on private copies, then re-run the relevant checks.
for pc, index, bit, test in [
    (0x1aca19f, 1, 8, first_reader),
    (0x1acd3d3, 1, 8, first_reader),
    (0x333157b, 4, 8, second_reader),
    (0x3331370, 1, 1, second_reader),
    (0x5481afe, 3, 16, lambda: child_call(0x5481afe, 0x5aefeb0)),
    (0x241a443, 3, 16, lambda: driver(*drivers[0], 0x5480950)),
    (0x593c62e, 4, 64, lambda: driver(*drivers[1], 0x5481900)),
    (0x593cb4b, 3, 8, lambda: driver(*drivers[2], 0x5480950)),
]:
    n, original = code[pc]
    raw = bytearray(b[pc-4096:pc-4096+n])
    raw[index] ^= bit
    (_, size, mnemonic, args), = md.disasm_lite(bytes(raw), pc)
    assert size == n
    code[pc] = (n, mnemonic + " " + args)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            test()
    except AssertionError as err:
        assert err.args[0][0] == hex(pc)
        print("rejected", hex(pc), raw.hex(), code[pc][1])
    else:
        raise AssertionError(hex(pc))
    finally:
        code[pc] = (n, original)

for row, other in zip(drivers, (0x5481900, 0x5480950, 0x5481900), strict=True):
    try:
        driver(*row, other)
    except AssertionError as err:
        assert err.args[0][0] == hex(row[1])
        print("rejected layout", hex(row[0]), hex(other))
    else:
        raise AssertionError(hex(other))
