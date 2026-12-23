"""Static node #115 signed opcode replay, from repository root."""
import hashlib
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_REG_RIP, X86_REG_RSP
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
P = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Consumer FDE, source LEA, table, SLT, SGT, compiler archive offset
ROWS = [
    (0x2962aa0, 0x2962fd5, 0x6441210, 0x2998e00, 0x2998a90, 0),
    (0x29a1290, 0x29a1535, 0x6441f00, 0x2998e00, 0x2998a90, 0),
    (0x4345480, 0x434571c, 0x6485ef8, 0x4335200, 0x4334ea0, 480),
    (0x433e7a0, 0x433edfc, 0x6486c60, 0x4335200, 0x4334ea0, 480),
    (0x4f00f10, 0x4f00fe2, 0x649eea0, 0x546ba50, 0x546b6f0, 480),
]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check_paths(elf):
    inv = json.loads((P.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
    facts = json.loads((P.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    name = "revm-interpreter"
    row, = [r for r in inv["vendored"] if r["directory"] == name]
    fact, = [r for r in facts["facts"] if r["key"] == "crate.z_vendor_dir"
             and r["value"]["dir"] == name]
    assert inv["target"]["sha256"] == SHA
    assert row["version_in_path"] is fact["value"]["version_in_path"] is None
    ro = elf.get_section_by_name(".rodata")
    data = ro.data()
    paths = list(re.finditer(rb"z_vendor/revm-interpreter/(src/[a-z_/]+\.rs)", data))
    assert sorted(m[1].decode() for m in paths) == row["source_files"]
    assert fact["evidence"]["occurrences"] == len(paths) == 9
    offset = ro["sh_offset"] + paths[0].start()
    assert int(fact["evidence"]["file_offset"], 16) == offset
    assert b"z_forks/revm-precompile/" in data and b"z_forks/revm-interpreter/" not in data
    print(f"inventory + provenance: {len(paths)} paths, first {offset:#x}, unversioned")


def check_leaf(start, code):
    ins = list(md.disasm(code, start))
    nodes = {i.address: i for i in ins}
    assert sum(i.size for i in ins) == len(code)
    todo, seen, exits = [start], set(), set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = nodes[pc]
        if i.mnemonic == "ret":
            exits.add(pc)
            continue
        assert i.mnemonic not in ("call", "jmp")
        if i.group(CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        todo.append(pc + i.size)
    assert seen == nodes.keys() and len(exits) == 2
    return len(ins)


def rip(ins, operand):
    mem = ins.operands[operand].mem
    assert mem.base == X86_REG_RIP and not mem.index
    return ins.address + ins.size + mem.disp


def compare(candidate, code):
    if candidate != code:
        raise ValueError("compiler body mismatch")


def replay(elf):
    check_paths(elf)
    sec = elf.get_section_by_name(".text")
    text = sec.data()
    eh = elf.get_dwarf_info().eh_frame_sec
    frames = CallFrameInfo(eh.stream, eh.size, eh.address, elf.get_dwarf_info().structs,
                           for_eh_frame=True)
    index = {}
    with open("work/index/node-115-fde.tsv") as rows:
        next(rows)
        for line in rows:
            a, end, size, section, va, *_ = line.split()
            if section == ".text":
                index[int(a, 16)] = (int(va, 16), int(size))

    def body(a):
        va, n = index[a]
        frame = frames._parse_entry_at(va - eh.address)
        assert isinstance(frame, FDE)
        assert (frame["initial_location"], frame["address_range"]) == (a, n)
        pos = a - sec["sh_addr"]
        assert 0 <= pos <= len(text) - n
        return text[pos:pos+n]

    rel = {a: (info, addend) for a, info, addend in
           struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())}
    archive = (P / "bodies.bin").read_bytes()
    assert len(archive) == 954
    matched = {}
    for owner, site, table, lt, gt, offset in ROWS:
        ins = md.disasm(body(owner), owner)
        src = next(i for i in ins if i.address == site)
        dst, size, call = next(ins), next(ins), next(ins)
        assert src.mnemonic == "lea" and src.op_str.startswith("rsi,") and rip(src, 1) == table
        assert dst.mnemonic == "lea" and dst.op_str.startswith("rdi,")
        assert dst.operands[1].mem.base == X86_REG_RSP
        assert (size.mnemonic, size.op_str, call.mnemonic) == ("mov", "edx, 0x800", "call")
        info, addend = rel[rip(call, 0)]
        assert info & 0xffffffff == 6 and addend == 0
        assert elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == "memcpy"
        for slot in range(256):
            kind, dest = rel[table + 8*slot]
            assert kind == 8 and dest in index
        print(f"{owner:#x} at {site:#x} memcpy {table:#x} -> SLT {lt:#x} SGT {gt:#x}")
        n = 237 if offset else 240
        for j, a in enumerate((lt, gt)):
            assert rel[table + 8*(0x12+j)] == (8, a)
            if a in matched:
                continue
            code = body(a)
            assert len(code) == n and not any(addr in rel for addr in range(a, a+n))
            count = check_leaf(a, code)
            off = offset + n*j
            compiled = archive[off:off+n]
            compare(compiled, code)
            # Swap the signed predicate for the other compiled handler, then
            # corrupt the actual target's underflow status immediate.
            for bad in (archive[offset+n*(1-j):offset+n*(2-j)],
                        code[:-2] + bytes([code[-2] ^ 1]) + code[-1:]):
                try:
                    compare(compiled, bad)
                except ValueError:
                    continue
                raise AssertionError("accepted corrupt or opposite handler")
            matched[a] = n
            print(f"  {a:#x} +{n} archive={off} reachable={count} {hashlib.sha256(code).hexdigest()}")
    assert len(matched) == 6 and sum(matched.values()) == 1428
    print("6 FDEs 1428/1428 exact, 0 masks, 6 wrong opcodes and 6 corrupt statuses rejected")


if __name__ == "__main__":
    with TARGET.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == SHA
        print(SHA)
        stream.seek(0)
        replay(ELFFile(stream))
