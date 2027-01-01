"""Replay the five error callback bindings on the authenticated ELF."""
import csv
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



if not __debug__:
    sys.exit("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
sections = {k: elf.get_section_by_name(k) for k in (".text", ".rodata", ".eh_frame")}
data = {k: v.data() for k, v in sections.items()}


def read(va, n, section=".rodata"):
    offset = va - sections[section]["sh_addr"]
    assert 0 <= offset <= len(data[section]) - n
    return data[section][offset:offset+n]


def rows(path):
    with open(path) as stream:
        return {int(r["start_va"], 16): r for r in csv.DictReader(stream, delimiter="\t")}


index = rows("work/index/node-115-fde.tsv")
inventory = rows(packet.parent / "RE-010-node115-action-wire-mapped-inventory/inventory.tsv")
windows = {w["start"]: w for w in json.load(open("research/catalogue/byte-coverage.json"), object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
           if w["target"] == "node115"}
print("mapped extent join", sorted(Counter(
    (windows[a]["component"] if windows[a]["end"] == int(r["end_va"], 16) else "partial")
    if a in windows else "absent" for a, r in inventory.items()).items()))
print("outside inventory action-wire starts", sum(
    w["component"] == "action-wire" and a not in inventory for a, w in windows.items()))
def relative_slots(raw):
    return {slot: dest for slot, kind, dest in struct.iter_unpack("<QQq", raw) if kind == 8}


rela = elf.get_section_by_name(".rela.dyn").data()
got = relative_slots(rela)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(a):
    row = index[a]
    pos = int(row["fde_va"], 16)
    # #115 pcrel sdata4 initial_location and 32-bit range.
    size, back, delta, n = struct.unpack("<IIiI", read(pos, 16, ".eh_frame"))
    assert size >= 12 and pos+4-back == int(row["cie_va"], 16)
    assert pos+8+delta == a and a+n == int(row["end_va"], 16)
    b = read(a, n, ".text")
    if a in windows:
        assert windows[a]["end"] == a+n
        assert hashlib.sha256(b).hexdigest() == windows[a]["target_body_sha256"]
    return b


def decode(a):
    b = body(a)
    ins = {x.address: x for x in md.disasm(b, a)}
    assert sum(x.size for x in ins.values()) == len(b)
    return ins


def rip(x):
    assert cs.x86.X86_REG_RIP in x.regs_access()[0]
    return x.address + x.size + x.disp


def table(ins, base, count):
    prefix = list(ins.values())
    j = next(i for i, x in enumerate(prefix) if x.mnemonic == "jmp")
    assert rip(prefix[j-3]) == base
    assert [x.op_str for x in prefix[j-2:j+1]] == [
        "rax, dword ptr [rcx + rax*4]", "rax, rcx", "rax"]
    assert [x.mnemonic for x in prefix[j-2:j+1]] == ["movsxd", "add", "jmp"]
    starts = [base+d for d, in struct.iter_unpack("<i", read(base, 4*count))]
    assert all(a in ins for a in starts)
    return starts


names = {"address": 0x4228d20, "text": 0x4228d60, "debug_address": 0x4228da0,
         "borrow": 0x41c68e0, "reason": 0x46dd780}
display = decode(0x46ef710)
arms = table(display, 0x7d8c1c, 418)
source = Path("src/action-wire/src/error_display/messages.rs").read_text()
assert list(display.values())[1].op_str == "eax, word ptr [rdi]"
seen = set()
checked_tags = set()
for tag, line in re.findall(r"^\s*(\d+) => &\[(.*)\],", source, re.M):
    expected = [(int(a, 16), int(o)) for a, o in re.findall(
        r"formatter_va: (0x\w+), source: PayloadRef\((\d+)\)", line)]
    if not any(a in names.values() for a, _ in expected):
        continue
    # Evaluate stack cells and pointer additions in the straight-line arm.
    pc = arms[int(tag)]
    regs = {"rdi": 0, "rsp": 0x10000000}
    mem = {}
    for _ in range(40):
        x = display[pc]
        pc += x.size
        if x.mnemonic == "call":
            assert got[rip(x)] == 0x1680500
            break
        dst, src = x.operands

        def ptr(op):
            m = op.mem
            assert not m.index
            return (pc if m.base == cs.x86.X86_REG_RIP else regs[x.reg_name(m.base)]) + m.disp

        if x.mnemonic == "lea":
            value = ptr(src)
            if value in names.values():
                seen.add(x.address)
        elif x.mnemonic == "add":
            value = regs[x.reg_name(dst.reg)] + src.imm
        else:
            assert x.mnemonic == "mov"
            if src.type == cs.CS_OP_MEM and src.mem.base == cs.x86.X86_REG_RSI:
                continue
            value = mem[ptr(src)] if src.type == cs.CS_OP_MEM else regs[x.reg_name(src.reg)]
        if dst.type == cs.CS_OP_MEM:
            mem[ptr(dst)] = value
        else:
            regs[x.reg_name(dst.reg)] = value
    else:
        raise AssertionError(tag)
    args = regs["rcx"]
    actual = [(mem[i+8], mem[mem[i]]) for i in range(args, args+16*len(expected), 16)]
    assert actual == expected, (tag, actual, expected)
    checked_tags.add(int(tag))
    print("tag", tag, hex(arms[int(tag)]), " ".join(f"{a:x}@+{o}" for a, o in actual))

assert seen == {x.address for x in display.values() if x.mnemonic == "lea"
                and x.operands[1].mem.base == cs.x86.X86_REG_RIP and rip(x) in names.values()}
assert len(seen) == 14 and len(checked_tags) == 13

fallback = decode(0x41c8ab0)
targets = table(fallback, 0x7c639c, 12)
assert len(set(targets)) == 12
for a in (0x1688740, 0x1680500, 0x167fa70, 0x5bb78a0, 0x5bb77d0, 0x5bb7fe0):
    body(a)
    print(hex(a), "catalogue raw", windows[a]["raw_equal"], windows[a]["label"][:90])

# Check the nested address Display -> H160 Debug -> LowerHex path.
def references(a):
    return [rip(x) for x in decode(a).values() if cs.x86.X86_REG_RIP in x.regs_access()[0]]


assert references(0x150d0c0) == [0x64e0b78, 0x43b857, 0x64df6f0]
assert references(0x5bb78a0) == [0x5bb77d0, 0x9400d5, 0x64df6f0]
assert references(0x5bb77d0) == [0x64ec1a8] and got[0x64ec1a8] == 0x5bb7fe0
assert read(0x9400d5, 6) == bytes.fromhex("c12000806000")

# Symbol roles to placement hypotheses. No target instructions supply object bytes.
bindings = {
    "fields..Address$u20$as$u20$core..fmt..Display": (0x64e0ae0, 0x150d0c0),
    "scalar..Hash20$u20$as$u20$core..fmt..Debug": (0x64e0b78, 0x5bb78a0),
    "4core3fmt5write": (0x64df6f0, 0x1680500),
    "6fields5other": (0x64ea670, 0x41c8ab0),
    "scalar..Amount": (0x64e5a68, 0x44e5c20),
    "3fmt5floatd": (0x64e0a78, 0x1688740),
    "9Formatter3pad": (0x64df720, 0x167fa70),
}


def compare(obj, section, start, slots):
    original = obj.get_section_by_name(section).data()
    actual = body(start)
    assert len(original) == len(actual), (section, len(original), len(actual))
    linked = bytearray(original)
    rels = obj.get_section_by_name(".rela"+section)
    syms = obj.get_section(rels["sh_link"])
    placements = []
    for r in rels.iter_relocations():
        off = r["r_offset"]
        sym = syms.get_symbol(r["r_info_sym"])
        assert r["r_addend"] == -4
        if r["r_info_type"] == 9:
            assert any(k in sym.name for k in bindings), sym.name
            (address, callee), = [v for k, v in bindings.items() if k in sym.name]
            assert slots[address] == callee, "wrong relative addend"
        else:
            assert r["r_info_type"] == 2
            dest = obj.get_section(sym["st_shndx"])
            if dest.name.startswith(".text."):
                assert "adapters..Text" in dest.name
                address = 0x41d5360
            elif dest.name.startswith(".rodata._ZN6fields5other"):
                address = 0x7c639c
                jt = obj.get_section_by_name(".rela"+dest.name)
                assert jt.num_relocations() == 12
                for i, entry in enumerate(jt.iter_relocations()):
                    assert entry["r_info_type"] == 2 and entry["r_offset"] == 4*i
                    ref = syms.get_symbol(entry["r_info_sym"])
                    assert obj.get_section(ref["st_shndx"]).name == section
                    assert start+ref["st_value"]+entry["r_addend"]-4*i == targets[i]
            else:
                assert dest.name.startswith(".rodata")
                chunk = dest.data()[sym["st_value"]:]
                literal = chunk[:sym["st_size"]] if sym["st_size"] else chunk
                if literal == b"Internal error":
                    address = 0x7c6728
                elif literal == b"\xc0\0":
                    address = 0x43b857
                else:
                    ro = data[".rodata"]
                    lo, hi = (0x7c6728, 0x7c6850) if start == 0x41c8ab0 and literal[0] != 28 else (0, 0)
                    pool = read(lo, hi-lo) if lo else ro
                    assert literal and pool.count(literal) == 1, literal
                    address = (lo or sections[".rodata"]["sh_addr"]) + pool.index(literal)
                assert read(address, len(literal)) == literal
        struct.pack_into("<i", linked, off, address-start-off-4)
        placements.append(f"{off:x}->{address:x}")
    diff = [i for i, (x, y) in enumerate(zip(original, actual)) if x != y]
    assert linked == actual, (section, [i for i in range(len(actual)) if linked[i] != actual[i]])
    print(hex(start), len(actual), "raw_diff", len(diff), "linked_diff 0", *placements)
    return len(actual), len(placements), len(diff)


rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    objects = {}
    for crate, dep in [("scalar", None), ("fields", "scalar"), ("adapters", "fields")]:
        cmd = rust + ["-O", "--crate-type=rlib", "--emit=obj,link", "--out-dir", tmp, "-L", tmp]
        if crate == "adapters":
            cmd[3:5] = ["--crate-type=lib", "--emit=obj"]
        if dep:
            cmd += ["--extern", f"{dep}={tmp}/lib{dep}.rlib"]
        subprocess.run(cmd+[packet/(crate+".rs")], check=True)
        objects[crate] = ELFFile(open(f"{tmp}/{crate}.o", "rb"))
    results = [compare(objects["adapters"], ".text."+k, a, got) for k, a in names.items()]
    for crate, key, a in [("fields", "6fields5other", 0x41c8ab0),
                          ("scalar", "scalar..Amount", 0x44e5c20),
                          ("fields", "fields..Address", 0x150d0c0),
                          ("adapters", "adapters..Text", 0x41d5360)]:
        obj = objects[crate]
        section, = [s.name for s in obj.iter_sections() if s.name.startswith(".text.") and key in s.name]
        if a == 0x41c8ab0:
            fallback_section = section
        results.append(compare(obj, section, a, got))
    assert list(map(sum, zip(*results))) == [732, 35, 140]
    print("total bytes, relocations, raw differing bytes", *map(sum, zip(*results)))
    bad_rela = bytearray(rela)
    old = struct.pack("<QQq", 0x64e5a68, 8, 0x44e5c20)
    assert rela.count(old) == 1
    struct.pack_into("<q", bad_rela, rela.index(old)+16, got[0x64e0ae0])
    bad = relative_slots(bad_rela)
    try:
        compare(objects["fields"], fallback_section, 0x41c8ab0, bad)
    except AssertionError as exc:
        assert str(exc) == "wrong relative addend"
        print("REJECTED: substitute address Display for Amount at slot 0x64e5a68")
    else:
        raise AssertionError("corrupt callback accepted")
