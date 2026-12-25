# SPDX-License-Identifier: MIT
"""Offline #115 caller placement. Run from repository root with assertions."""
import hashlib
import io
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda b: hashlib.sha256(b).hexdigest()
binary = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(binary) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(binary), platform.python_version(), cs.__version__, elftools.__version__)
elf = ELFFile(io.BytesIO(binary))
loads = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments()
         if s["p_type"] == "PT_LOAD"]


def read(p, n):
    j, = [o+p-v for v, o, k in loads if v <= p and p+n <= v+k]
    return binary[j:j+n]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
index = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, _, _, fde, *_ = line.split()
    index[int(start, 16)] = int(end, 16), int(fde, 16)


def frame(p):
    end, f = index[p]
    size, back, delta, length = struct.unpack("<IIiI", read(f, 16))
    cie = f+4-back
    assert (read(cie+8, 4) == b"\x01zR\0" and read(cie+16, 1) == b"\x1b" or
            read(cie+8, 6) == b"\x01zPLR\0" and read(cie+24, 1) == b"\x1b")
    assert size >= 13 and f+8+delta == p and end == p+length
    print("FDE", hex(f), hex(p), length)
    return read(p, length)


def decode(p):
    body = frame(p)
    ins = {i.address: i for i in md.disasm(body, p)}
    assert sum(i.size for i in ins.values()) == len(body)
    branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins for i in branches)
    print("decoded", len(ins), "local edges", len(branches))
    return ins


def ref(i, mnemonic):
    assert i.mnemonic == mnemonic
    if i.operands[0].type == cs.CS_OP_IMM:
        addr = i.operands[0].imm
    else:
        op, = [o for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
        addr = i.address+i.size+op.mem.disp
    print("peer", hex(i.address), i.bytes.hex(), hex(addr))
    return addr


rela = elf.get_section_by_name(".rela.dyn").data()
rel = {x: v for x, t, v in struct.iter_unpack("<QQq", rela) if t == 8}


def unique(p):
    slot, = [x for x, v in rel.items() if v == p]
    print("relative", hex(slot), "->", hex(p))
    return slot


# Resolve every symbol before opening either caller body.
peer = decode(0x4479470)
assert peer[0x4479482].op_str == "rdi, 0x60"
lookup = ref(peer[0x4479486], "call")
default = unique(0x44e9f40)
assert ref(peer[0x4479498], "lea") == default
assert ref(peer[0x447948b], "mov") == default+120 and read(default+120, 4) == struct.pack("<I", 3)
once_table = ref(peer[0x4479509], "lea")
once_loc = ref(peer[0x4479510], "lea")
assert once_table+32 == unique(0x44db370) and rel[once_table+24] == 0x44dd1b0
assert struct.unpack("<QQ", read(once_table+8, 16)) == (8, 8)
err_table, = [x-24 for x, v in rel.items() if v == 0x46ef6d0 and rel.get(x-24) == 0x44e0810]
drop = rel[err_table]
assert struct.unpack("<QQ", read(err_table+8, 16)) == (112, 16)
for p in (lookup, drop, 0x44dd1b0, 0x44db370, 0x46ef6d0, 0x5c87d50, 0x1680c30, 0x1680cab):
    frame(p)
divisor = ref(decode(0x1505b70)[0x1505c32], "divsd")
message = ref(decode(0x2422fe0)[0x242317a], "lea")
assert read(divisor, 8) == struct.pack("<d", 1e6)
assert read(message, 43) == b"called `Result::unwrap()` on an `Err` value"
ro = elf.get_section_by_name(".rodata")
data = ro.data()
path = b"l1/src/dex_registry/clearinghouses.rs"
location, = [x for x, v in rel.items() if ro["sh_addr"] <= v < ro["sh_addr"]+len(data)
             and data.startswith(path, v-ro["sh_addr"]) and
             read(x+8, 16) == struct.pack("<QII", len(path), 11, 29)]
n, row, col = struct.unpack("<QII", read(once_loc+8, 16))
assert read(rel[once_loc], n).endswith(b"/library/std/src/sync/once.rs") and (row, col) == (219, 20)
plt = elf.get_section_by_name(".rela.plt")
symbols = elf.get_section(plt["sh_link"])
slot, = [r["r_offset"] for r in plt.iter_relocations() if r["r_info_type"] == 7 and
         symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
stubs = elf.get_section_by_name(".plt")
resume, = [i.address for i in md.disasm(stubs.data(), stubs["sh_addr"])
           if i.mnemonic == "jmp" and i.operands[0].type == cs.CS_OP_MEM and
           i.operands[0].mem.base == cs.x86.X86_REG_RIP and i.address+i.size+i.disp == slot]
print("resume", hex(resume), hex(slot))
fold = 0x3bebd70
bindings = {
    "drop_in_place": (4, drop), "lookup": (4, lookup), "DEFAULT": (2, default),
    "shortfall": (9, unique(fold)), "Once4call": (9, unique(0x5c87d50)),
    "unwrap_failed": (9, unique(0x1680c30)), "panic_in_cleanup": (9, unique(0x1680cab)),
    "_Unwind_Resume": (4, resume),
}
# Anonymous data by consumer role in the rebuilt object.
anon = {0x1fd: once_table, 0x204: once_loc, 0x236: err_table, 0x23d: location}
probe = Path(__file__).resolve().parent.parent/"RE-007-node115-whole-dex-registry-proof"
flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Ccodegen-units=1",
         "-Coverflow-checks=yes", "--crate-type=lib"]
print(subprocess.check_output(flags[:2]+["-V"], text=True).strip(), *flags[2:])
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libdeps.rlib"
    out = Path(tmp)/"check.o"
    for src in ("deps.rs", "check.rs"):
        print(src, sha((probe/src).read_bytes()))
    subprocess.run(flags+[probe/"deps.rs", "-o", lib], check=True)
    subprocess.run(flags+[probe/"check.rs", "--extern", f"deps={lib}", "--emit=obj", "-o", out], check=True)
    obj = ELFFile(io.BytesIO(out.read_bytes()))
sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN5check5check17h")]
raw = sec.data()
assert len(raw) == 622
assert raw == (probe.parent/"RE-007-node115-dex-registry-limits/body.bin").read_bytes()
print("object", raw.hex())
rs = obj.get_section_by_name(".rela"+sec.name)
syms = obj.get_section(rs["sh_link"])
fields = []
for r in rs.iter_relocations():
    off, kind, add = (r[k] for k in ("r_offset", "r_info_type", "r_addend"))
    sym = syms.get_symbol(r["r_info_sym"])
    section = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
    name = sym.name or section.name
    if "LCPI" in name or name.startswith(".rodata"):
        n = 43 if name.startswith(".rodata") else 8 if off in (0x110, 0x17c, 0x18c) else 16
        val = section.data()[sym["st_value"]:sym["st_value"]+n]
        if n == 16:
            assert data.count(val) == 1
            addr = ro["sh_addr"]+data.index(val)
        else:
            addr = divisor if n == 8 else message
        assert read(addr, n) == val
        expected = 2
    elif name.startswith(".data.rel.ro"):
        expected, addr = 2, anon[off]
    else:
        (expected, addr), = [v for k, v in bindings.items() if k in name]
    assert kind == expected and add == (116 if off in (0xb3, 0x1f6) else -4)
    assert raw[off:off+4] == bytes(4)
    fields.append((off, addr, add))
    print("RELA", hex(off), kind, add, hex(addr), name)
assert len(fields) == 24 and len({o+j for o, _, _ in fields for j in range(4)}) == 96


def compare(base, target, relocations):
    # Compare each predicted field independently. No writes to either input.
    covered = set()
    for off, addr, add in relocations:
        value = addr+add-(base+off)
        assert struct.unpack_from("<i", target, off)[0] == value, hex(off)
        covered.update(range(off, off+4))
    assert len(target) == len(raw)
    assert all(x == y for j, (x, y) in enumerate(zip(raw, target)) if j not in covered)


def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError("corruption accepted")


for base, count in [(0x2c03530, 96), (0x54f3710, 82)]:
    caller = decode(base)
    target = b"".join(i.bytes for i in caller.values())
    diff = [j for j, (x, y) in enumerate(zip(raw, target)) if x != y]
    assert len(diff) == count
    compare(base, target, fields)
    print(hex(base), sha(target), "raw differences", *map(hex, diff))
    print("predicted 622/622 no masks")
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        reject(compare, base, bad, fields)
    reject(compare, base, target, [(o, s+8 if o == 0xd9 else s, a) for o, s, a in fields])
    print("rejected 622 single-byte mutations and wrong shortfall GOT slot")
    for offset in (0xbf, 0xc2, 0xc9, 0xcd, 0xd7, 0xdd, 0xe0, 0x114, 0x117, 0x119, 0x128, 0x140):
        i = caller[base+offset]
        print(hex(i.address), i.mnemonic, i.op_str)

# Derive initialized bytes, leaving unwritten padding unknown.
init = decode(rel[default])
closure = decode(rel[once_table+32])
assert closure[0x44db390].op_str == "rdi, [rsp + 8]"
assert closure[0x44db395].op_str == "qword ptr [rbx]"


def row(stores):
    temp = {}
    zero = False
    for i in stores:
        if i.mnemonic == "xorps":
            assert i.op_str == "xmm0, xmm0"
            zero = True
        if not i.op_str.startswith(("qword ptr [rdi", "dword ptr [rdi", "xmmword ptr [rdi")):
            continue
        dst, src = i.operands
        if src.type == cs.CS_OP_IMM:
            value = src.imm
        else:
            assert zero and i.reg_name(src.reg) == "xmm0"
            value = 0
        temp.update(enumerate(value.to_bytes(dst.size, "little"), dst.mem.disp))
    regs, cell = {}, {}
    for pc, i in closure.items():
        if not 0x44db397 <= pc < 0x44db3de:
            continue
        dst, src = i.operands
        assert i.mnemonic in ("mov", "movups")
        if src.type == cs.CS_OP_MEM:
            assert i.reg_name(src.mem.base) == "rsp"
            regs[dst.reg] = range(src.mem.disp-8, src.mem.disp-8+src.size)
        else:
            assert i.reg_name(dst.mem.base) == "rbx" and len(regs[src.reg]) == dst.size
            cell.update(enumerate(regs[src.reg], dst.mem.disp))
    assert cell == {j: j for j in range(120)}
    words = tuple(int.from_bytes(bytes(temp[cell[k]] for k in range(j, j+8)), "little")
                  for j in (0, 8, 24, 72))
    assert words == (0, 8, 0, 0)
    return words


print("default cap, pointer, length, balance", row(init.values()))
print("constructor", b"".join(i.bytes for i in init.values()).hex())
print("publish", read(0x44db390, 0x44db3de-0x44db390).hex())
bad = bytearray(b"".join(i.bytes for i in init.values()))
assert init[0x44e9f43].op_str == "qword ptr [rdi + 0x48], 0"
bad[7] = 1
reject(row, md.disasm(bad, 0x44e9f40))
print("rejected default balance 1")
code = decode(fold)
# Follow the empty flat case. Log the straight-line blocks for audit.
edges = {0x3bebd87: 0x3bebdac, 0x3bebdb3: 0x3bebddd, 0x3bebe4b: 0x3bebe76,
         0x3bebe7a: None, 0x3bebe89: None, 0x3bebeab: 0x3bebfca,
         0x3bebfd3: None, 0x3bebfd9: 0x3bec0a2}
pc = start = fold
seen = []
while True:
    i = code[pc]
    assert i.mnemonic != "call"
    end = pc+i.size
    if i.group(cs.CS_GRP_JUMP) or i.mnemonic == "ret":
        print("flat", hex(start), read(start, end-start).hex(), (i.mnemonic+" "+i.op_str).rstrip())
        if i.mnemonic == "ret":
            break
        seen.append(pc)
        if edges[pc] is not None:
            assert edges[pc] == i.operands[0].imm
            end = edges[pc]
        start = end
    pc = end
assert seen == list(edges) and pc == 0x3bec0d4
print("PASS")
