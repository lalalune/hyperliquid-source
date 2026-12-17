"""Static comparison for node 115. Run via replay.sh."""
import hashlib
import io
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

build = Path(sys.argv[1])
binary = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(binary))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
relative = {p: a for p, kind, a in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}


def read(va, size, section):
    s = elf.get_section_by_name(section)
    delta = va - s["sh_addr"]
    assert 0 <= delta <= s["sh_size"] - size
    offset = s["sh_offset"] + delta
    return binary[offset:offset+size]


def body(fde, va, size):
    length, cie, pc, extent = struct.unpack("<IIiI", read(fde, 16, ".eh_frame"))
    assert length >= 12 and fde + 4 - cie in (0xca6ed8, 0x103d604)
    assert (fde + 8 + pc, extent) == (va, size)
    return read(va, size, ".text")


def decode(raw, va):
    ins = list(md.disasm(raw, va))
    assert sum(i.size for i in ins) == len(raw)
    return ins


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def location(p):
    n, line, col = struct.unpack("<QII", read(p+8, 16, ".data.rel.ro"))
    path = read(relative[p], n, ".rodata").decode()
    return path.split("/z_vendor/")[-1], line, col


prefix = b"/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/"
paths = [prefix + x for x in (b"src/map.rs", b"src/map/core.rs", b"src/map/core/entry.rs")]
assert binary.count(prefix) == 3 and binary.index(b"z_vendor/indexmap/") == 0x4336d0
assert all(binary.count(x+b"\0") == 1 for x in paths)
assert b"z_forks/indexmap/" not in binary
starts = {binary.index(x) for x in paths}
sites = [location(p) for p, a in relative.items() if a in starts]
assert (len(sites), len(set(sites))) == (52, 14)
print("3 paths 52 descriptors 14 coordinates")
caller = 0x433d850
slot = 0x64e7bf8
assert relative[slot] == caller
for fde, va, size, addr in [(0x118c06c, 0x2c41710, 3149, 0x2c41bd3),
                            (0x135b284, 0x5594110, 3663, 0x55945ba),
                            (0x135b720, 0x559d4c0, 3676, 0x559d96a)]:
    ins = decode(body(fde, va, size), va)
    call, = [i for i in ins if i.address == addr]
    assert call.mnemonic == "call" and rip(call) == slot
    print("incoming", hex(va), hex(addr), call.bytes.hex(), hex(slot), hex(caller))


def check_flow(raw, va, offsets, destinations):
    ins = decode(raw, va)
    by_pc = {i.address: i for i in ins}
    branches = [(i.mnemonic, i.operands[0].imm-va) for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert branches == list(zip(["je", "jae", "jb", "jne", "jmp"], destinations))
    assert all(va+d in by_pc for d in destinations)
    sub, = [i for i in ins if i.mnemonic == "sub" and i.op_str.endswith(", rbx")]
    assert by_pc[sub.address+sub.size].mnemonic == "jb"
    assert by_pc[sub.address+sub.size+2].mnemonic == "jne"
    for off, op in offsets.items():
        i = by_pc[va+off]
        assert i.mnemonic + " " + i.op_str == op, (hex(off), i.op_str)
    print("CFG", hex(va), branches, "sub", sub.op_str)
    return ins


target = body(0xe9d3e8, caller, 217)
ops = {0x1b: "mov rsi, qword ptr [r14 + 0x40]", 0x6b: "test rax, rax",
       0x83: "mov rdi, qword ptr [rax - 8]", 0x87: "cmp rdi, r15",
       0x8c: "lea rax, [rdi + rdi*4]", 0x90: "mov rcx, qword ptr [rbp + rax*8 + 8]",
       0x95: "sub rcx, rbx", 0xb6: "mov qword ptr [rax + 8], rcx",
       0xba: "add rsp, 0x58"}
edges = [0xba, 0xc9, 0xba, 0xab, 0xba]
native = check_flow(target, caller, ops, edges)
assert [i.operands[0].imm for i in native if i.bytes[0] == 0xe8] == [
    0x4717440, 0x3ee63c0, 0x4718410]
assert rip(native[-3]) == 0x6486c48 and rip(native[-1]) == 0x64df620
assert relative[0x64df620] == 0x1680cbf
assert location(0x6486c48) == ("indexmap/src/map/core/entry.rs", 186, 22)
print("target", target.hex())
bad = bytearray(target)
assert bad[0x98] == 0x72
bad[0x98] = 0x76  # jbe would also discard exact exhaustion
try:
    check_flow(bytes(bad), caller, ops, edges)
except AssertionError:
    print("rejected jb -> jbe at 0x433d8e8")
else:
    raise ValueError("accepted corrupted branch")

objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(build.glob("example.example.*.rcgu.o"))]


def section(name):
    (obj, symbol), = [(o, z) for o in objects for z in o.get_section_by_name(".symtab").iter_symbols()
                      if z.name == name and z["st_size"]]
    sec = obj.get_section(symbol["st_shndx"])
    assert symbol["st_value"] == 0 and symbol["st_size"] == sec.data_size
    rels = obj.get_section_by_name(".rela"+sec.name)
    symbols = obj.get_section_by_name(".symtab")
    records = [(r["r_offset"], r["r_info_type"], symbols.get_symbol(r["r_info_sym"]))
               for r in rels.iter_relocations() if r["r_addend"] == -4]
    assert len(records) == rels.num_relocations()
    return obj, sec.data(), records


obj, rebuilt, calls = section("reduce")
assert len(rebuilt) == 224
print("probe", rebuilt.hex())
check_flow(rebuilt, 0, {0x93: ops[0x8c], 0x97: ops[0x90], 0x9c: ops[0x95],
                        0xbd: ops[0xb6], 0xc1: "add rsp, 0x68"},
           [0xc1, 0xd0, 0xc1, 0xb2, 0xc1])
assert [(i, k) for i, k, _ in calls] == [(35, 4), (100, 4), (172, 4), (211, 2), (220, 9)]
for (_, _, sym), name in zip(calls, ["4hash", "4find", "17swap_remove_entry", "", "panic_bounds_check"]):
    assert name in sym.name
    print("probe relocation", sym.name or obj.get_section(sym["st_shndx"]).name)
desc = obj.get_section(calls[3][2]["st_shndx"])
assert struct.unpack_from("<II", desc.data(), 16) == (186, 22)
assert len(section("lookup")[1]) == 159
body(0xef9bf0, 0x4716730, 188)
print("lookup extent 159 vs 188")


def compare(symbol, fde, va, size, slots):
    obj, code, fields = section(symbol)
    ref = body(fde, va, size)
    decode(ref, va)
    assert len(code) == size and [(p, k) for p, k, _ in fields] == slots
    mask = {p+j for p, _, _ in fields for j in range(4)}
    diff = {i for i in range(size) if code[i] != ref[i]}
    assert diff == mask
    print(hex(va), symbol, "equal", size-len(diff), "/", size, "object", hashlib.sha256(code).hexdigest())
    for p, kind, sym in fields:
        dest = va+p+4+struct.unpack_from("<i", ref, p)[0]
        print(p, kind, hex(dest), location(dest) if kind == 2 and dest != 0x7be695 else sym.name)
    return fields


erase = compare(calls[2][2].name, 0xefa260, 0x4718410, 235,
                [(183, 4), (199, 2), (205, 9), (212, 2), (218, 9), (225, 2), (231, 9)])
assert "swap_remove_finish" in erase[0][2].name
assert 0x4718410+187+struct.unpack_from("<i", read(0x47184c7, 4, ".text"))[0] == 0x3ec9410
compare(erase[0][2].name, 0xe6dd88, 0x3ec9410, 380,
        [(272, 2), (278, 9), (325, 9), (332, 2), (338, 9), (345, 2),
         (352, 2), (363, 9), (370, 2), (376, 9)])
compare(calls[0][2].name, 0xef9fc0, 0x4717440, 363, [(117, 4)])
compare(calls[1][2].name, 0xe6ee6c, 0x3ee63c0, 300,
        [(226, 2), (232, 9), (261, 2), (267, 9), (274, 2), (283, 9), (290, 2), (296, 9)])
