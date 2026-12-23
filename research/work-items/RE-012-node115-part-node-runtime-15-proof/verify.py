"""Static RE-012 replay. Compare encoded fields numerically, never rewrite code."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack
import sys

import capstone as cs
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")
w = Path(sys.argv[1]) / "objects"
target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(target.open("rb"))
linked = ELFFile((w / "checkpoint_listing").open("rb"))
text = elf.get_section_by_name(".text")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section.data_size - size
    elf.stream.seek(section["sh_offset"] + offset)
    return elf.stream.read(size)


eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       DWARFStructs(True, 32, 8), True)


def frame(addr, entry, size):
    f = frames._parse_entry_at(entry - eh["sh_addr"])
    assert (f["initial_location"], f["address_range"]) == (addr, size)
    return f


def decode(code, base):
    ins = {i.address - base: i for i in md.disasm(code, base)}
    assert sum(i.size for i in ins.values()) == len(code)
    return ins


def operand(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    assert i.reg_name(i.operands[0].mem.base) == "rip"
    return i.address + i.size + i.disp


# Independent path-set peer supplies the six common dependencies.
peer = 0x15b57a0
frame(peer, 0x105755c, 274)
common = {k + i.size - 4: operand(i)
          for k, i in decode(read(text, peer, 274), peer).items()
          if i.mnemonic == "call" and k != 66}
assert set(common) == {134, 182, 222, 244, 262, 270}
relative = {a: v for a, t, v in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if t == 8 and a in (common[182], common[244])}
assert relative == {0x64df4a0: 0x635de30, 0x64e0e58: 0x152d390}
for offset, entry, size in [(134, 0x104ed94, 207), (182, 0x102d9c8, 165),
                            (222, 0xcae5e0, 279), (244, 0x104d6d8, 287),
                            (262, 0xcba454, 124)]:
    dest = common[offset]
    frame(relative.get(dest, dest), entry, size)
plt = next(md.disasm(read(elf.get_section_by_name(".plt"), common[270], 6), common[270]))
rel = elf.get_section_by_name(".rela.plt")
assert plt.mnemonic == "jmp"
assert [elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name
        for r in rel.iter_relocations() if r["r_offset"] == operand(plt)] == ["_Unwind_Resume"]
print("peer", hex(peer), "GOT", {hex(k): hex(v) for k, v in relative.items()})

# The two target producers are identified without reading either caller.
producers = {}
for va, entry in [(0x153f470, 0x104f514), (0x1540a40, 0x104f748)]:
    frame(va, entry, 832)
    ins = decode(read(text, va, 832), va)
    for off in (104, 464):
        assert ins[off].op_str == "byte ptr [rax + 0x18], 1"
        assert ins[off + 4].mnemonic == "jne"
        assert ins[off].mnemonic == ins[104].mnemonic
        print(hex(va + off), ins[off].mnemonic, ins[off].op_str, "jne", hex(operand(ins[off+4])))
    producers[{"test": "jne", "cmp": "je"}[ins[104].mnemonic]] = va
assert len(producers) == 2

symbols = {s.name: s for s in linked.get_section_by_name(".symtab").iter_symbols()}
lf = {f["initial_location"]: f for f in linked.get_dwarf_info().EH_CFI_entries()
      if hasattr(f, "lsda_pointer")}


def cfi(f):
    return [(row["pc"] - f["initial_location"], row["cfa"].reg, row["cfa"].offset,
             sorted((k, v.type, v.arg) for k, v in row.items() if isinstance(k, int)))
            for row in f.get_decoded().table]


def reject(check, name):
    try:
        check()
    except AssertionError:
        print("rejected", name)
        return
    raise ValueError(name)


def compare(code, raw, fields, base):
    occupied = set()
    for k, dest in fields.items():
        assert int.from_bytes(code[k:k+4], "little", signed=True) == dest - 4 - (base + k)
        occupied.update(range(k, k + 4))
    assert len(code) == len(raw) == 274
    assert all(a == b for k, (a, b) in enumerate(zip(code, raw)) if k not in occupied)


def exception(data, source):
    assert data == source
    # ULEB128 call-site table, no LPStart or type table.
    assert data[:4] == bytes([255, 255, 1, len(data)-4])
    it = iter(data[4:])

    def number():
        n = shift = 0
        while True:
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
            shift += 7

    rows = [[number() for _ in range(4)] for _ in range(3)]
    assert rows == [[0, 205, 0, 0], [205, 43, 253, 0], [248, 26, 0, 0]]
    assert not list(it)


names = {67: "SpecFromIter", 134: "bulk_build_from_sorted_iter", 182: "_rjem_sdallocx",
         222: "insertion_sort_shift_left", 244: "driftsort_main", 262: "drop_in_place",
         270: "_Unwind_Resume"}
seen = set()
for path in sorted(w.glob("checkpoint_listing.checkpoint_listing.*-cgu.?.rcgu.o")):
    obj = ELFFile(path.open("rb"))
    for sym in obj.get_section_by_name(".symtab").iter_symbols():
        if sym["st_size"] != 274 or "BTreeSet" not in sym.name or "from_iter" not in sym.name:
            continue
        assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        rs = obj.get_section_by_name(".rela" + sec.name)
        fields = dict(common)
        print("object", sym.name, raw.hex())
        offsets = []
        for r in rs.iter_relocations():
            k = r["r_offset"]
            offsets.append(k)
            ref = obj.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
            name = ref.name or obj.get_section(ref["st_shndx"]).name
            assert names[k] in name and r["r_addend"] == -4
            assert r["r_info_type"] == (9 if k in (182, 244) else 4)
            if k == 67:
                vec = symbols[name]
                section = linked.get_section(vec["st_shndx"])
                start = vec["st_value"] - section["sh_addr"]
                body = section.data()[start:start+vec["st_size"]]
                vi = decode(body, 0)
                flags = [i for i in vi.values() if i.mnemonic == "test"
                         and i.op_str == "byte ptr [rax + 0x18], 1"]
                branches = [vi[i.address+i.size].mnemonic for i in flags]
                assert len(branches) == 2 and branches[1] == "je"
                branch = branches[0]
                jump = vi[flags[1].address + flags[1].size]
                take, skip = operand(jump), jump.address + jump.size
                if branch == "jne":
                    take, skip = skip, take
                assert vi[take].op_str == "rbx, r15" and vi[skip].op_str == "r13, r13"
                assert vi[take + 6].op_str == "r14, qword ptr [rax + 0x10]"
                assert vi[skip + 13].mnemonic == "call"
                fields[k] = producers[branch]
                print("source vector", len(body), [(hex(i.address), b) for i, b in zip(flags, branches)], "retain", hex(take))
            print(k, r["r_info_type"], -4, name, hex(fields[k]))
        assert sorted(offsets) == sorted(names)
        base, entry = {"jne": (0x15b58c0, 0x1057598), "je": (0x15b59e0, 0x10575d4)}[branch]
        assert base not in seen
        seen.add(base)
        f = frame(base, entry, 274)
        code = read(text, base, 274)
        compare(code, raw, fields, base)
        ins = decode(code, base)
        for k, i in ins.items():
            if i.group(cs.CS_GRP_JUMP):
                assert operand(i) - base in ins
            if i.mnemonic == "call":
                assert fields[k + i.size - 4] == operand(i)
                print(hex(i.address), "call", hex(operand(i)))
        assert ins[199].op_str == "r14, 0x15" and ins[203].mnemonic == "jae"
        assert operand(ins[203]) == base + 231
        assert ins[253].op_str == "rbx, rax"
        source = obj.get_section_by_name(".gcc_except_table." + sym.name).data()
        data = read(elf.get_section_by_name(".gcc_except_table"), f.lsda_pointer, len(source))
        print("object LSDA", source.hex())
        exception(data, source)
        rebuilt = lf[symbols[sym.name]["st_value"]]
        assert cfi(f) == cfi(rebuilt)
        table = linked.get_section_by_name(".gcc_except_table")
        pos = rebuilt.lsda_pointer - table["sh_addr"]
        assert table.data()[pos:pos+len(source)] == source
        print(hex(base), "raw", sum(x == y for x, y in zip(raw, code)), "placed 274/274",
              "CFI rows", len(cfi(f)), "LSDA", hex(f.lsda_pointer), data.hex())
        damaged = bytearray(data)
        damaged[12] ^= 1
        reject(lambda: exception(damaged, source), "landing pad corruption")
        reject(lambda: compare(code, raw, {**fields, 67: producers['je' if branch == 'jne' else 'jne']}, base),
               "swapped projection")
        for off in (202, 244):
            damaged = bytearray(code)
            damaged[off] ^= 1
            reject(lambda: compare(damaged, raw, fields, base), "target bit flip +" + str(off))
assert seen == {0x15b58c0, 0x15b59e0}
