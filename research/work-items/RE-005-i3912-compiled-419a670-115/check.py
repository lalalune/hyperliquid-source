# SPDX-License-Identifier: MIT
"""RE-005 #3912, unlinked Rust vs node 115. No placement or coverage."""
import hashlib
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_R8, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
root, out = map(Path, sys.argv[1:])
baseline = Path(__file__).with_name("baseline.log").read_bytes()
prior = root / "research/work-items/RE-007-i3920-dex-registry-outcome-encoders/offline.log"
assert baseline in prior.read_bytes() and b"node 1062 bytes, probe 728" in baseline
node = open(root / "artifacts/node/115/hl-node", "rb")
digest = hashlib.file_digest(node, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(node)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, size):
    node.seek(next(elf.address_offsets(va, size)))
    return node.read(size)


start = 0x419a670
pc = 0x1292794 + 8
delta, size = struct.unpack("<iI", read(pc, 8))
assert (pc + delta, size) == (start, 1062)
call = 0x44bffdb
assert read(call, 1) == b"\xe8"
assert call + 5 + struct.unpack("<i", read(call+1, 4))[0] == start
parent = {i.address: i for i in md.disasm(read(0x44bfe10, 551), 0x44bfe10)}
assert parent[0x44bffc2].op_str == "r14, 0x60"
assert parent[0x44bffd8].op_str == "r8, r14"
name = parent[0x44bffc6]
assert read(name.address + name.size + name.disp, 21) == b"UnvalidatedCollection"
target = read(start, size)


def decode(body):
    ins = list(md.disasm(body, 0))
    assert sum(i.size for i in ins) == len(body)
    assert [o.mem.disp for i in ins for o in i.operands
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_R8] == [8, 16]
    return ins


def linked(body):
    fields = {}
    for i in decode(body):
        if i.mnemonic == "call" or (i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP):
            end = i.address + i.size
            fields[end-4] = start + end + struct.unpack_from("<i", body, end-4)[0]
    return fields


fields = linked(target)
print("FDE", hex(start), size, hashlib.sha256(target).hexdigest())
for k, v in fields.items():
    print("target +%03x -> %x" % (k, v))
assert len(fields) == 22
literal = read(fields[0x38b], 14)
assert literal == b"expected tuple"
loc = fields[0x3e4]
[(filename,)] = [(a,) for p, t, a in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                 if p == loc and t == 8]
record = read(loc, 24)
assert struct.unpack("<QQII", record) == (0, 61, 525, 17)
path = read(filename, 61)
assert path.endswith(b"/rmp-serde/src/encode.rs")
print("panic", hex(loc), hex(filename), "rmp-serde/src/encode.rs", 525, 17, hashlib.sha256(path).hexdigest())


def section(e, r):
    sym = e.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    return e.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None


def relocs(e, sec):
    return list(e.get_section_by_name(".rela"+sec.name).iter_relocations())


def summarize(label):
    e = ELFFile(open(out/(label+".o"), "rb"))
    [sym] = [s for s in e.get_section_by_name(".symtab").iter_symbols()
             if "serialize_newtype_struct" in s.name and s["st_size"]]
    assert "14FallibleWriter" in sym.name and "3Vec" in sym.name and "4Pair" in sym.name
    code = e.get_section(sym["st_shndx"])
    b = code.data()
    assert len(b) == sym["st_size"] and sym["st_value"] == 0
    ins = decode(b)
    rel = relocs(e, code)
    mask = set()
    print(label, sym.name)
    refs = {}
    for r in rel:
        k = r["r_offset"]
        assert r["r_info_type"] in (2, 4, 9) and r["r_addend"] == -4
        mask.update(range(k, k+4))
        sec = section(e, r)
        name = sec.name if sec else e.get_section_by_name(".symtab").get_symbol(r["r_info_sym"]).name
        print("  +%03x type=%d" % (k, r["r_info_type"]), name)
        refs[k] = (name, sec)
    raw = sum(x == y for x, y in zip(b, target))
    fixed = [i for i in range(min(len(b), size)) if i not in mask]
    same = sum(b[i] == target[i] for i in fixed)
    print(label, len(b), hashlib.sha256(b).hexdigest(), "gap", len(b)-size,
          "raw prefix", raw, "fixed prefix", same, "/", len(fixed), "RELA", len(rel))
    names = [name for name, _ in refs.values()]
    if label == "default":
        assert sum("try_for_each" in n for n in names) == 2
        assert not any("write_str" in n for n in names)
        return
    buffered = [k for k,(n,_) in refs.items() if "write_str" in n and "3Vech" in n]
    assert len(buffered) == 2
    checks = [i.op_str for i in ins if i.address-4 in buffered]
    if label == "extra":
        assert "rax, 2" not in checks
        assert sum("rust_dealloc" in n for n in names) == 1
        print("extra: buffered returns unchecked", checks)
        return
    assert len(b) == 1124 and len(rel) == 23
    assert refs[0x3b3][1].data() == literal
    data = refs[0x431][1]
    assert data.data() == record
    [ptr] = relocs(e, data)
    assert (ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0)
    assert section(e, ptr).data()[:len(path)] == path
    # Match by role, including the reordered fallback and buffered blocks.
    groups = [
        ("write_array_len", "14FallibleWriter", 0x3d50270, [0xa5,0xf7,0x16f,0x2a4]),
        ("write_str", "14FallibleWriter", 0x41c6110, [0x118,0x134,0x18e,0x1a8,0x2c5,0x2e1]),
        ("write_str", "3Vech", 0x41c6610, [0x329,0x345]),
        ("SerializeSeq3end", "DefaultConfig", 0x41acea0, [0x1cd]),
        ("do_reserve_and_handle", "RawVecInner", 0x43bd910, [0x39b]),
        ("_Unwind_Resume", "", 0x63f0a50, [0x460]),
    ]
    for fn, ty, dest, offsets in groups:
        assert [k for k,(name,_) in refs.items() if fn in name and ty in name] == offsets
        assert list(fields.values()).count(dest) == len(offsets)
        print("role", fn, ty, hex(dest), len(offsets))
    # PC-relative field starts, grouped by specialization and row position.
    for _, _, dest, offsets in groups[1:3]:
        sites = [k for k, v in fields.items() if v == dest]
        for j, (obj, va) in enumerate(zip(offsets, sites, strict=True)):
            disp = 8 + 24*(j % 2)
            for seq, off in ((ins, obj), (decode(target), va)):
                idx = next(i for i,x in enumerate(seq) if x.address == off-1)
                assert seq[idx].mnemonic == "call"
                ptr, length = seq[idx-3:idx-1]
                assert ptr.op_str.startswith("rsi, ") and length.op_str.startswith("rdx, ")
                m, n = ptr.operands[1].mem, length.operands[1].mem
                assert (m.base, m.index) == (n.base, n.index)
                assert (m.disp, n.disp) == (disp, disp+8)
                assert seq[idx+1].mnemonic == "cmp" and seq[idx+1].op_str == "rax, 2"
                assert seq[idx+2].mnemonic in ("jne", "je")
            print("string +%03x -> target +%03x row +%d/+%d checked" % (obj, va, disp, disp+8))
    print("data match", literal.decode(), "and panic source record")
    for k in fields:
        corrupt = bytearray(target)
        corrupt[k] ^= 1
        assert linked(bytes(corrupt)) != fields
    print("rejected", len(fields), "target displacement mutations")


for mode in ("default","pair","extra"):
    summarize(mode)
