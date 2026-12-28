"""Check #115 gossip receipt's native edges, option constructor and marker path."""
from hashlib import file_digest, sha256
from pathlib import Path
from struct import iter_unpack
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Enable assertions for the trace checks.")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Each entry is an ELF VA reached by linear decoding from the given FDE.
# None denotes a direct branch. Other entries require R_X86_64_RELATIVE.
edges = {
    0x2ad7140: {
        0x2ad90dc: (None, 0x1561530),
        0x2ad9155: (0x64e6c58, 0x5d35660),
        0x2ad918a: (0x64e7378, 0x5d34c50),
        0x2ad9197: (0x64e7380, 0x5d34c70),
        0x2ad9269: (None, 0x2a0e110),
        0x2ad965e: (0x64e6f68, 0x5d34700),
        0x2ad9768: (0x64e09e0, 0x1505a50),
        0x2ad9d82: (None, 0x1561530),
        0x2ada402: (None, 0x1561530),
        0x2adb052: (0x64e7398, 0x5d34a50),
        0x2adbd48: (None, 0x2a0e680),
    },
    0x2a0e680: {
        0x2a0e697: (0x64e6f70, 0x5d34d60),
        0x2a0e6c2: (0x64e6f78, 0x5d34410),
    },
    0x5d34c70: {0x5d34c74: (None, 0x60b2170)},
    0x1505a50: {0x1505b37: (0x64e09e8, 0x15024a0)},
    0x15024a0: {0x150264b: (0x64e0a00, 0x1502da0)},
    0x5d34d60: {},
}
# Check fields, leaving padding at +6..7 and +12..15 unconstrained.
constructor = {
    0x5d34d68: "bf18000000",  # operator new(24)
    0x5d34d72: "31d2",
    0x5d34d74: "c70000000000",
    0x5d34d7a: "66895004",
    0x5d34d7e: "c7400804000000",
    0x5d34d85: "48c7401000000000",
}
default_write = {
    0x2a0e6a6: "4989c6",
    0x2a0e6a9: "498b7c2430",
    0x2a0e6ae: "48c744240800000000",
    0x2a0e6b7: "488d4c2408",
    0x2a0e6bc: "4889c6",
    0x2a0e6bf: "4c89ea",
}
bounds = {}
with Path("work/index/node-115-fde.tsv").open() as index:
    next(index)
    for line in index:
        start, end, _, kind, *_ = line.split("\t")
        if kind == ".text" and int(start, 16) in edges:
            bounds[int(start, 16)] = int(end, 16)
assert bounds.keys() == edges.keys()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True

def destination(ins, rels):
    assert ins.mnemonic == ("jmp" if ins.address == 0x5d34c74 else "call")
    op = ins.operands[0]
    if op.type == cs.x86.X86_OP_IMM:
        return None, op.imm
    assert op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    slot = ins.address + ins.size + op.mem.disp
    return slot, rels.get(slot)

def trace():
    seen = set()
    fields = constructor | default_write
    slots = {slot for group in edges.values() for slot, _ in group.values() if slot}
    with Path("artifacts/node/115/hl-node").open("rb") as f:
        assert file_digest(f, "sha256").hexdigest() == digest
        f.seek(0)
        elf = ELFFile(f)
        print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
        text = elf.get_section_by_name(".text")
        relocations = elf.get_section_by_name(".rela.dyn").data()
        rels = {va: dst for va, typ, dst in iter_unpack("<QQq", relocations)
                if va in slots and typ == 8}
        assert rels.keys() == slots
        for start, group in edges.items():
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            raw = f.read(bounds[start] - start)
            print(f"FDE {start:x}..{bounds[start]:x} sha256={sha256(raw).hexdigest()}")
            last = start
            for ins in decoder.disasm(raw, start):
                a = ins.address
                last = a + ins.size
                extra = ""
                if a in group:
                    actual = destination(ins, rels)
                    assert actual == group[a], hex(a)
                    slot, dst = actual
                    extra = f" -> {dst:x}"
                    if slot:
                        extra += f" slot={slot:x}"
                    # Force one bad displacement at every selected branch.
                    bad = bytearray(ins.bytes)
                    bad[-1] ^= 1
                    assert destination(next(decoder.disasm(bad, a)), rels) != actual
                    seen.add(a)
                elif a in fields:
                    assert ins.bytes.hex() == fields.pop(a)
                elif start != 0x5d34d60 and not (
                    0x2ad90c4 <= a < 0x2ad90dc or 0x2ad9d6c <= a < 0x2ad9d82 or
                    0x2ada3ec <= a < 0x2ada402 or 0x1505b27 <= a < 0x1505b37
                ):
                    continue
                print(f"{a:x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}{extra}".rstrip())
            assert last == bounds[start]
    assert not fields and len(seen) == sum(map(len, edges.values()))
    expected = "24 0 0 0 0 0 0 4 0"
    measured = Path(__file__).with_name("options.txt").read_text(encoding="utf-8").strip()
    assert measured == expected
    print(f"{len(seen)} edges verified, {len(slots)} slots, {len(seen)} bad displacements rejected")
    print("Options size and fields", measured)

trace()
