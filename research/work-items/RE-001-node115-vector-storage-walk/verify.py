"""Check the #115 vector loop, both last-string paths and the allocation tail."""
from hashlib import sha256
from pathlib import Path
import sys

import capstone
from capstone.x86_const import X86_OP_REG, X86_OP_MEM, X86_REG_RBX, X86_REG_RBP, X86_REG_RDI

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import vector_destructor_115 as model  # noqa: E402

ADDRESS = 0x5D5E220
END = 0x5D5E5C1
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def offsets():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if not (sha256(data).hexdigest() == TARGET):
        raise AssertionError()
    frame, = (f for f in fde_extents(data)[1] if f["start"] == ADDRESS)
    if not (frame["end"] == END and frame["section"] == ".text"):
        raise AssertionError()
    section, = (s for s in sections(data) if s["name"] == ".text")
    start = section["offset"] + ADDRESS - section["address"]
    code = data[start:start+END-ADDRESS]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(code, ADDRESS)}
    if not (sum(i.size for i in ins.values()) == len(code)):
        raise AssertionError()
    fields = []
    for va, i in ins.items():
        if i.mnemonic != "mov" or not 0x5D5E240 <= va <= 0x5D5E550:
            continue
        dest, src = i.operands
        if src.type == X86_OP_MEM and src.mem.base == X86_REG_RBX and dest.type == X86_OP_REG:
            if dest.reg in (X86_REG_RDI, X86_REG_RBP):
                fields.append((dest.reg == X86_REG_RBP, src.mem.disp))
    if not (len(fields) == 20 and [i for i, (tree, _) in enumerate(fields) if tree] == [3, 4]):
        raise AssertionError()
    for at in [0x5D5E560, 0x5D5E5A0]:
        if not (ins[at].mnemonic == "add" and ins[at].operands[0].reg == X86_REG_RBX):
            raise AssertionError()
        if not (ins[at].operands[1].imm == 0x3F0):
            raise AssertionError()
    for at in [0x5D5E573, 0x5D5E5AA]:
        if not (ins[at].mnemonic == "jne" and ins[at].operands[0].imm == 0x5D5E240):
            raise AssertionError()
    if not (ins[0x5D5E580].mnemonic == "je" and ins[0x5D5E580].operands[0].imm == 0x5D5E5B8):
        raise AssertionError()
    if not (ins[0x5D5E582].op_str == "rsi, qword ptr [r13 + 0x10]"):
        raise AssertionError()
    if not (ins[0x5D5E589].mnemonic == "sub" and ins[0x5D5E589].op_str == "rsi, rbx"):
        raise AssertionError()
    if not (ins[0x5D5E594].mnemonic == "jmp" and ins[0x5D5E594].operands[0].imm == 0x63F0D80):
        raise AssertionError()
    print("Linux x86-64 node 115", TARGET, "Capstone", capstone.__version__)
    print(hex(ADDRESS), hex(END), len(code), sha256(code).hexdigest())
    print("String and tree offsets", " ".join(hex(off) for tree, off in fields))
    return fields


def main():
    fields = offsets()
    strings = [off for tree, off in fields if not tree]
    trees = [off for tree, off in fields if tree]
    item = {"trees": {off: None for off in trees}, "strings": {}}
    vector = {"begin_present": True, "elements": [item], "capacity_bytes": 3 * 0x3F0}
    end = [("delete-storage", 3 * 0x3F0)]

    class Alias(str):
        pass

    for record in [vector, item]:
        for name in list(record):
            record[Alias(name)] = record.pop(name)
            # Use a valid inline record so only the key identity can fail.
            item["strings"].update({off: model.StringField("inline") for off in strings})
            try:
                model.destroy_vector(vector)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted aliased key " + name)
            record[name] = record.pop(name)
    print("Rejected five aliased record keys")
    short = model.StringField("inline")
    heap = [model.StringField("heap", (1 << 64) + i - 1) for i in range(18)]
    for mask in range(1 << 18):
        expected = []
        for i, off in enumerate(strings):
            is_heap = mask & (1 << i)
            item["strings"][off] = heap[i] if is_heap else short
            if is_heap:
                expected.append(("delete-string", hex(off), i))
        if not (model.destroy_vector(vector) == expected + end):
            raise AssertionError()
    print(1 << 18, "storage combinations passed")
    for off in trees:
        item["trees"][off] = model.Node(hex(off))
    mixed = [("delete-node", hex(off), 0x60) if tree else
             ("delete-string", hex(off), strings.index(off)) for tree, off in fields]
    for n in (0, 1, 2, 3):
        vector["elements"] = [dict(item, trees={off: model.Node(hex(off)) for off in trees}) for _ in range(n)]
        if not (model.destroy_vector(vector) == n * mixed + end):
            raise AssertionError()
    print("Zero through three elements retain the full allocation size")


if __name__ == "__main__":
    main()
