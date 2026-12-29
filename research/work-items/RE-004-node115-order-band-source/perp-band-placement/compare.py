"""Predict placement from other references, prior to comparing either body."""
import json
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "research/work-items/RE-001-node115-registry-row-labels")
import verify as elf

raw = Path("artifacts/node/115/hl-node").read_bytes()
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__ or elf.sha(raw) != pin:
    raise ValueError("digest or Python mode")
print(pin, capstone.__version__)
im = elf.Image(raw)
bounds = {(f["start"], f["end"]) for f in elf.eh_frame_records(raw, im.sections)[1]}
ro, = [s for s in im.sections if s["name"] == ".rodata"]
pool = im.get(ro["address"], ro["size"])
slot, = [a for a, r in im.relocs().items() if r[:2] == (8, 0x421a520)]
print("unique RELATIVE slot", hex(slot), "-> 0x421a520")
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
assert (0x3c0f840, 0x3c0fb01) in bounds
scalars = {}
for i in cs.disasm(im.get(0x3c0f840, 705), 0x3c0f840):
    if i.mnemonic in ("addsd", "movsd", "mulsd") and i.disp_size == 4:
        op = i.operands[1]
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            dest = i.address+i.size+i.disp
            scalars.setdefault(im.get(dest, 8), set()).add(dest)
            print("spot", hex(i.address), i.bytes.hex(), hex(dest))
assert len(scalars) == 3


def compare(unit, name, base, end, expected):
    assert (base, end) in bounds
    obj = Path(f"work/i3908/{unit}1.o").read_bytes()
    sections = elf.sections(obj)

    def section(key):
        s, = [s for s in sections if s["name"] == key]
        return obj[s["offset"]:s["offset"]+s["size"]]

    syms = list(struct.iter_unpack("<IBBHQQ", section(".symtab")))
    strings = section(".strtab")

    def symbol(sym):
        return strings[sym[0]:].split(b"\0")[0].decode()

    code = section(".text."+name)
    fn, = [s for s in syms if symbol(s) == name]
    assert fn[4:] == (0, end-base) and len(code) == end-base
    refs = {i.address+i.disp_offset: i for i in cs.disasm(code, 0)
            if i.disp_offset + 4 == i.size and any(o.type == capstone.x86.X86_OP_MEM
            and o.mem.base == capstone.x86.X86_REG_RIP for o in i.operands)}
    placed = bytearray(code)
    print(name, "object", elf.sha(obj), "unlinked", elf.sha(code), code.hex())
    offsets = []
    for off, info, addend in struct.iter_unpack("<QQq", section(".rela.text."+name)):
        kind = info & 0xffffffff
        sym = syms[info >> 32]
        ins = refs.pop(off)
        assert addend == -4 and ins.address+ins.size == off+4
        if kind == 9:
            assert symbol(sym) == "exempt" and sym[3] == 0 and ins.mnemonic == "call"
            dest = slot
            detail = "exempt"
        else:
            assert kind == 2
            sec = sections[sym[3]]["name"]
            width = {".rodata.cst16": 16, ".rodata.cst8": 8}[sec]
            literal = section(sec)[sym[4]:sym[4]+width]
            assert len(literal) == width
            if width == 8:
                dest, = scalars[literal]
            else:
                pos = pool.index(literal)
                dest = ro["address"]+pos
                assert dest % 16 == 0
            assert im.get(dest, width) == literal
            detail = f"{literal.hex()} occurrences={pool.count(literal)}"
        offsets.append(off)
        struct.pack_into("<i", placed, off, dest+addend-(base+off))
        print(hex(off), kind, symbol(sym), addend, hex(dest), detail)
    assert not refs and len(offsets) == expected
    target = im.get(base, end-base)
    diff = [i for i, (x,y) in enumerate(zip(code,target)) if x != y]
    print("target", hex(base), hex(end), elf.sha(target), target.hex())
    print("unlinked differences", diff)
    print("placed differences", [i for i,(x,y) in enumerate(zip(placed,target)) if x != y])
    assert placed == target
    if unit == "perp":
        Path("work/i3908/perp-placed.bin").write_bytes(placed)
    for off in offsets:
        bad = placed.copy()
        struct.pack_into("<i", bad, off, struct.unpack_from("<i", bad, off)[0]+8)
        assert bad != target
    for j in range(len(code)):
        bad = placed.copy()
        bad[j] ^= 1
        assert bad != target
    print(json.dumps(dict(start=base, end=end, raw_equal=len(code)-len(diff),
                          placed_equal=len(code), rejected_shifts=len(offsets),
                          rejected_bit_flips=len(code), sha256=elf.sha(placed))))
    if unit == "perp":
        registry = json.loads(Path("research/byte-windows/fp-risk.json").read_text(encoding="utf-8"))
        row, = [r for r in registry["windows"] if r["start"] == base]
        source = row["source"]
        prior = Path(source["path"]).read_bytes()[source["offset"]:source["offset"]+len(code)]
        print(row["id"], "same unlinked body", prior == code)
        assert elf.sha(prior) == source["body_sha256"] and prior == code


compare("exempt", "exempt", 0x421a520, 0x421a67b, 16)
compare("perp", "perp_gate", 0x4488300, 0x44883e3, 8)
