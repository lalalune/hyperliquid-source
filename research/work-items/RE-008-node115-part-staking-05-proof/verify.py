"""RE-008 #3928. Run from the checkout root with assertions enabled."""
import hashlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FOLD, SEARCH, NEXT, GOT = 0x4351520, 0x455ABB0, 0x37C9490, 0x64DFB50
src = Path("src/node115-staking-weight-comparison")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, base):
    code = {i.address - base: i for i in md.disasm(data, base)}
    assert sum(i.size for i in code.values()) == len(data)
    return code


def body(elf, name, base, expected):
    section, = [s for s in elf.iter_sections()
                if s.name.startswith(".text.") and name in s.name]
    data = bytearray(section.data())
    rel = elf.get_section_by_name(".rela" + section.name)
    symbols = elf.get_section(rel["sh_link"])
    found = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        assert r["r_addend"] == -4 and data[off:off+4] == bytes(4)
        if sym.name == "memcmp":
            assert r["r_info_type"] in (9, 41, 42)
            dest = GOT
        else:
            assert r["r_info_type"] == 4 and sym["st_value"] == 0
            target = elf.get_section(sym["st_shndx"]).name
            assert target.startswith(".text.")
            dest, = [a for key, a in (("advance", NEXT), ("locate", SEARCH)) if key in target]
        found[off] = dest
        struct.pack_into("<i", data, off, dest - (base + off + 4))
    assert found == expected, found
    print(name, "relocations", [(hex(k), hex(v)) for k, v in sorted(found.items())])
    return section.data(), bytes(data)


def ins(i):
    return i.mnemonic + " " + i.op_str


# Explicitly check the different iterator save/restore schedules. r14 in
# the object holds the iterator except during tree descent.
SAVES = {
    False: {0x12: "mov qword ptr [rsp + 0x18], rdi"},
    True: {0xe: "mov r14, rdi", 0x2e: "mov qword ptr [rsp + 0x10], r14",
           0x47: "mov r14, qword ptr [rsp + 0x10]",
           0x179: "mov r14, qword ptr [rsp + 0x10]"},
}


def graph(data, obj):
    code = decode(data, FOLD)
    for off, value in SAVES[obj].items():
        assert ins(code[off]) == value
    seen = set()
    ids = {}
    nodes = []

    def visit(off):
        if off in ids:
            return ids[off]
        assert off not in seen
        seen.add(off)
        i = code[off]
        after = off + i.size
        if off in SAVES[obj] or i.mnemonic == "nop":
            ids[off] = visit(after)
            return ids[off]
        if i.mnemonic == "jmp":
            ids[off] = visit(i.operands[0].imm - FOLD)
            return ids[off]
        idx = ids[off] = len(nodes)
        nodes.append(None)
        op = ins(i)
        if obj:
            if off == 0x57:
                assert op == "mov rdi, r14"
                op = "mov rdi, qword ptr [rsp + 0x18]"
            elif 0xe <= off <= 0x191:
                # Register lifetimes: map or value pointer, sum or slot.
                value = 0x40 <= off <= 0x44 or 0x97 <= off < 0x130 or 0x16c <= off <= 0x170
                op = re.sub("r12|r15", lambda m: "r15" if m[0] == "r12"
                            else ("r12" if value else "r14"), op)
                op = op.replace("[rsp + 0x18]", "[rsp + 0x10]")
        if i.mnemonic == "call":
            arg = i.operands[0]
            if arg.type == cs.CS_OP_IMM:
                assert arg.imm in (NEXT, SEARCH)
            else:
                assert arg.mem.base == cs.x86.X86_REG_RIP
                assert i.address + i.size + arg.mem.disp == GOT
                op = "call [memcmp]"
        edges = [] if i.mnemonic == "ret" else [visit(after)]
        if i.group(cs.CS_GRP_JUMP):
            op = i.mnemonic
            edges.append(visit(i.operands[0].imm - FOLD))
        nodes[idx] = (op, edges)
        return idx

    visit(0)
    assert all(i.mnemonic == "nop" for k, i in code.items() if k not in seen)
    return nodes


def compare(target, rust):
    a, b = graph(target, False), graph(rust, True)
    assert len(a) == len(b)
    for j, (x, y) in enumerate(zip(a, b)):
        assert x == y, (j, x, y)
    return len(a)


def main():
    print("RE-008 #3928 part-staking-05", "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == DIGEST
        print("node #115", DIGEST)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        frames = elf.get_section_by_name(".eh_frame")
        bodies = {}
        for addr, size, rec in [(0x422e0f0, 387, 0xe8ccd8), (FOLD, 418, 0xe9e16c),
                                (SEARCH, 492, 0xed0dd8), (NEXT, 545, 0x1214194)]:
            f.seek(frames["sh_offset"] + rec - frames["sh_addr"])
            length, cie, delta, span = struct.unpack("<IIiI", f.read(16))
            assert length >= 12 and rec + 4 - cie in (frames["sh_addr"], 0x103d604)
            assert rec + 8 + delta == addr and span == size
            f.seek(text["sh_offset"] + addr - text["sh_addr"])
            bodies[addr] = f.read(size)
            print("FDE", hex(rec), hex(addr), span)
        caller = decode(bodies[0x422e0f0], 0x422e0f0)[0x10]
        assert ins(caller) == "call 0x4351520"
        print(hex(caller.address), caller.bytes.hex(), ins(caller))
        reloc, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                  if r["r_offset"] == GOT]
        assert reloc["r_info_type"] == 6 and reloc["r_addend"] == 0
        assert elf.get_section_by_name(".dynsym").get_symbol(reloc["r_info_sym"]).name == "memcmp"
        print(hex(GOT), "GLOB_DAT memcmp")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp) / "fold.o"
        cmd = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib",
               "--emit=obj", "-O", "-C", "overflow-checks=yes", str(src / "lib.rs")]
        print(*cmd, "-o <temporary>/fold.o")
        subprocess.run(cmd + ["-o", str(out)], check=True)
        with out.open("rb") as f:
            obj = ELFFile(f)
            raw, search = body(obj, "locate", SEARCH,
                               dict.fromkeys([0x44, 0xbd, 0x119, 0x190, 0x1bd], GOT))
            assert search == bodies[SEARCH]
            print("search raw differences", [hex(j) for j, (a, b) in
                  enumerate(zip(raw, search)) if a != b], "resolved 492/492")
            raw, fold = body(obj, "selected_weight", FOLD,
                             {0x16: NEXT, 0x5b: NEXT, 0xc3: GOT, 0x137: SEARCH})
    target = bodies[FOLD]
    print("fold lengths target/object", len(target), len(raw),
          "raw differing offsets in common prefix", sum(a != b for a, b in zip(target, raw)))
    for base, offsets in [(FOLD, [0xe, 0x17, 0x44, 0x4d, 0x58, 0x72, 0x8e, 0xc1,
                                  0x115, 0x136, 0x143, 0x151, 0x15d, 0x168, 0x170, 0x18e]),
                          (SEARCH, [0x34, 0x42, 0x5a, 0xba, 0xf6, 0x19e])]:
        code = decode(bodies[base], base)
        for k in offsets:
            i = code[k]
            print(hex(i.address), i.bytes.hex(), ins(i))
    print("fold normalized CFG nodes matched", compare(target, fold))
    for off, old, new in [(0x4e, 0x82, 0x83), (0x173, 0x20, 0x18)]:
        corrupt = bytearray(target)
        assert corrupt[off] == old
        corrupt[off] = new
        try:
            compare(bytes(corrupt), fold)
        except AssertionError as exc:
            print("rejected", hex(FOLD + off), exc)
        else:
            raise AssertionError("mutation survived")


if __name__ == "__main__":
    main()
