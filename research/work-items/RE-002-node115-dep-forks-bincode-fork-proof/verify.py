"""RE-002 #3929. Run from repo root after build.sh. No captured code runs."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
P = Path(__file__).resolve().parent
W = P.parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROW, BYTE, BLOB, VEC, MSG = 0x4e04cc0, 0x4e04fc0, 0x5824b60, 0x5825670, 0x5821940
digest = lambda b: hashlib.sha256(b).hexdigest()
load = lambda path: json.loads(path.read_text())
prov = load(W / "RE-002-build-provenance/provenance-115.json")
inv = load(W / "RE-002-node115-vendor-inventory/inventory.json")
f = open("artifacts/node/115/hl-node", "rb")
assert digest(f.read()) == SHA == prov["sha256"] == inv["target"]["sha256"]
elf = ELFFile(f)
print("RE-002 #3929 node115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(va, size):
    f.seek(next(elf.address_offsets(va, size)))
    data = f.read(size)
    assert len(data) == size
    return data


def relative():
    s = elf.get_section_by_name(".rela.dyn")
    return {slot: add for slot, info, add in struct.iter_unpack("<QQq", s.data()) if info == 8}


rel = relative()
fork, = [x for x in inv["forks"] if x["directory"] == "bincode-fork"]
fact, = [x["evidence"] for x in prov["facts"] if x["value"] == "bincode-fork"]
ro = elf.get_section_by_name(".rodata")
data = ro.data()
prefix = b"z_forks/bincode-fork/"
assert data.count(prefix) == fact["occurrences"] == len(fork["source_files"]) == 4
assert ro["sh_offset"] + data.index(prefix) == int(fact["file_offset"], 16)
for path, expected in zip(fork["source_files"], [(3, 93, 13), (2, 499, 20), (6, 78, 9), (2, 171, 22)]):
    name = prefix + path.encode()
    va = ro["sh_addr"] + data.index(name)
    slots = [a for a, dest in rel.items() if dest == va]
    count, line, col = expected
    assert len(slots) == count
    assert all(struct.unpack("<QII", read(a+8, 16)) == (len(name), line, col) for a in slots)
    print(path, hex(va), "locations,line,col", expected)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
sizes = {MSG: 342, VEC: 633, ROW: 457, BYTE: 89, BLOB: 249, 0x5821250: 229}
ins = {}
with open("work/index/node-115-fde.tsv") as t:
    next(t)
    for line in t:
        start, end, _, _, addr, cie, *_ = line.split()
        a = int(start, 16)
        if a not in sizes:
            continue
        h = int(addr, 16)
        _, back, delta, n = struct.unpack("<IIiI", read(h, 16))
        assert h+4-back == int(cie, 16) and h+8+delta == a and n == sizes[a] == int(end, 16)-a
        block = {i.address: i for i in md.disasm(read(a, n), a)}
        assert sum(i.size for i in block.values()) == n
        for i in block.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm in block
        ins.update(block)
        print("FDE", addr, start, end, len(block), "instructions")


def check(pc, mnemonic, args):
    i = ins[pc]
    assert (i.mnemonic, i.op_str) == (mnemonic, args), (hex(pc), i.mnemonic, i.op_str)


def rip(pc):
    i = ins[pc]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return pc+i.size+i.disp


check(0x582198b, "test", "ecx, ecx")
check(0x582198d, "jne", "0x5821a20")
assert rip(0x5821a20) == 0x938568 and read(0x938568, 9) == b"EvmKvsMsg"
assert rip(0x5821a72) == 0x64b0f20 and rel[0x64b0f20] == 0x444056
assert rip(0x5821993) == ROW
assert ins[0x5821993].op_str.startswith("rdx,")
check(0x58219a4, "call", hex(VEC))
check(0x582567e, "mov", "r14, rdx")
check(0x58256b1, "shl", "rax, 5")
check(0x58257a0, "call", "r14")
for pc, i in ins.items():
    if 0x582567e < pc < 0x58257a0:
        assert not ({cs.x86.X86_REG_R14, cs.x86.X86_REG_R14D} & set(i.regs_access()[1]))
print("EvmKvsMsg tag0 5821993 -> rdx -> 5825670 -> r14 at 58257a0 -> 4e04cc0")

# Bind the length reader via the earlier fully placed u64 implementation.
cgu = W / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements"
u64, = [x for x in load(cgu/"linked-comparison.json")["windows"] if x["start"] == "0x5821250"]
off = u64["linked_offset"]
assert (cgu/"linked-code.bin").read_bytes()[off:off+229] == read(0x5821250, 229)
assert "Decode" in u64["symbol"] and not u64["residual"]
wave = W / "RE-008-i3926-consensus-relocations-wave3-115"
blob = bytearray((wave/"placed.bin").read_bytes()[26198:26198+249])
assert digest(blob) == "6690d214e7f9b5960b779c0a8ec66380e1b4ce0f012cb39cafaddb7aac169cc6"
struct.pack_into("<i", blob, 26, 0x5821250-BLOB-30)
assert blob == read(BLOB, 249)
check(0x5824ba8, "mov", "byte ptr [rbx], 2")
check(0x5824bd8, "sub", "rbp, r15")
check(0x5824bdb, "jae", "0x5824be2")
check(0x5824bdd, "mov", "byte ptr [rbx], 1")
check(0x5824be0, "jmp", "0x5824c47")
print("RE-008 wave3 +26 u64 -> 0x5821250, 249/249; limit tag 2, truncated payload tag 1")


def section(crate, token):
    obj, = Path("work/brow").glob("main."+crate+".*.o")
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        s, = [s for s in e.iter_sections() if s.name.startswith(".text.") and token in s.name]
        rs = e.get_section_by_name(".rela"+s.name)
        fields = []
        if rs:
            symbols = e.get_section(rs["sh_link"])
            for r in rs.iter_relocations():
                fields.append((r["r_offset"], r["r_info_type"], r["r_addend"],
                               symbols.get_symbol(r["r_info_sym"]).name))
        return s.data(), fields


assert section("read", "u8$u20$as") == (read(BYTE, 89), [])
other, _ = section("bytes", "5bytes5bytes")
assert len(other) == len(blob) and other[44] != blob[44]
print("u8 callback 89/89; fresh bytes::bytes rejected, equal bytes",
      sum(x == y for x, y in zip(other, blob)), "/249; +44", hex(other[44]), "!=", hex(blob[44]))

# Symbol bindings from sibling placement and independently registered helper windows.
bindings = {
    "u8$u20$as": (2, BYTE), "5bytes5bytes": (4, BLOB),
    "_rjem_realloc": (9, 0x64df588), "12handle_error": (9, 0x64df498),
    "_rjem_sdallocx": (9, 0x64df4a0), "_Unwind_Resume": (4, 0x63f0a50),
}
assert [rel[a] for a in (0x64df588, 0x64df498, 0x64df4a0)] == [0x635a7a0, 0x141e264, 0x635de30]
plt = elf.get_section_by_name(".rela.plt")
jump, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
assert elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
assert read(0x63f0a50, 6) == b"\xff\x25"+struct.pack("<i", 0x64ee178-0x63f0a56)
raw, fields = section("read", "4read4pair")
assert raw == bytes.fromhex((W/"RE-012-node115-gossip-evm-pair/rebuilt.hex").read_text())
assert len(fields) == 14 and len(raw) == 457
target = read(ROW, 457)


def link(byte_reader):
    code = bytearray(raw)
    for pos, kind, addend, sym in fields:
        (k, dest), = [v for key, v in bindings.items() if key in sym]
        assert (kind, addend) == (k, -4)
        if dest == BLOB:
            dest = byte_reader
        struct.pack_into("<i", code, pos, dest + addend - ROW - pos)
    return code


linked = link(BLOB)
assert linked == target
for pos, kind, addend, sym in fields:
    print("+%03d type=%d %s -> %#x" % (pos, kind, sym, ROW+pos+4+struct.unpack_from("<i", linked, pos)[0]))
print("row raw", sum(x == y for x, y in zip(raw, target)), "linked 457/457 mask=0", digest(linked))
assert link(0x232bd60) != target
for pos in range(len(target)):
    corrupt = bytearray(target)
    corrupt[pos] ^= 1
    assert linked != corrupt
print("rejected sibling reader and 457 single-byte corruptions")
for filename, code in [("linked.hex", linked), ("reader.hex", blob)]:
    out = P / filename
    if sys.argv[1:] == ["--emit"]:
        out.write_text(code.hex()+"\n")
    assert bytes.fromhex(out.read_text()) == code
