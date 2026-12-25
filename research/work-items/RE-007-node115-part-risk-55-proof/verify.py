# SPDX-License-Identifier: MIT
"""Predict all update_leverage fields without consulting its target instructions."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

SRC = ROOT / "src/node115-risk-leverage-update"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(i):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def ref(i):
    op = i.operands[-1]
    if op.type == X86_OP_IMM:
        return op.imm
    assert op.mem.base == X86_REG_RIP
    return i.address + i.size + op.mem.disp


def read(va, size):
    for base, data in sections:
        if base <= va and va + size <= base + len(data):
            return data[va-base:va-base+size]
    raise ValueError(hex(va))


def function(va):
    return decode(read(va, ends[va]-va), va)


def peers():
    caller = function(0x4203320)
    for a in (0x4203832, 0x4203834, 0x4203836, 0x4203838, 0x4203845, 0x4203847):
        show(caller[a])
    assert ref(caller[0x4203838]) == 0x420384c and caller[0x4203847].mnemonic == "call"
    start = ref(caller[0x4203847])
    assert start == 0x44831a0 and ends[start] == 0x44834f3
    sibling = function(0x4483500)
    calls = [i for i in sibling.values() if i.mnemonic == "call"]
    assert len(calls) == 8
    for i in calls:
        show(i)
    targets = [ref(i) for i in calls]
    assert targets[:3] == [0x4717860, 0x47172c0, 0x3ed2d10]
    assert len(set(targets[3:7])) == 1
    assert [dyn[t] for t in targets[3:]] == [0x4524e40]*4 + [0x1680cbf]
    roles = dict(zip(("get_mut", "hash", "get_index_of", "quantity_alert",
                      "panic_bounds_check"), targets[:4]+targets[-1:], strict=True))
    for slot in targets[3::4]:
        print("RELATIVE", hex(slot), "->", hex(dyn[slot]))
    add = function(0x4473d10)
    for a in (0x4475658, 0x447565b, 0x447569d, 0x447569f, 0x44756a6,
              0x44756ac, 0x44756af, 0x44756b6):
        show(add[a])
    assert [add[a].mnemonic for a in (0x4475658, 0x447565b, 0x44756b6)] == ["add", "jb", "cmovb"]
    assert ref(add[0x447565b]) == 0x447569d and ref(add[0x44756a6]) == targets[3]
    loads = [i for i in sibling.values() if i.mnemonic == "lea" and i.disp_offset
             and i.operands[-1].mem.base == X86_REG_RIP]
    assert len(loads) == 5
    for i in loads + [add[0x447569f]]:
        show(i)
        dest = ref(i)
        n, line, col = struct.unpack("<QII", read(dest+8, 16))
        path = read(dyn[dest], n).decode()
        key = Path(path).name
        assert (line, col) == {"mod.rs": (833, 1), "impl_ntl.rs": (26, 1),
                               "impl_sz.rs": (9, 1), "map.rs": (820, 30)}[key]
        assert roles.setdefault(key, dest) == dest
        print("peer location", hex(dest), hex(dyn[dest]), key, line, col)
    return start, roles


def relas(obj, section):
    tab = obj.get_section_by_name(".rela"+section.name)
    syms = obj.get_section(tab["sh_link"])
    for r in tab.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        sec = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym.name or sec.name, sec


def location(obj, sec, roles):
    [(off, typ, addend, _, strings)] = relas(obj, sec)
    assert (off, typ) == (0, 1)
    n, line, col = struct.unpack_from("<QII", sec.data(), 8)
    path = strings.data()[addend:addend+n].decode()
    key = Path(path).name
    va = roles[key]
    size, tl, tc = struct.unpack("<QII", read(va+8, 16))
    original = read(dyn[va], size).decode()
    if key == "map.rs":
        assert path.endswith("/src/map.rs") and original.endswith("/src/map.rs")
    else:
        assert original == path == "l1/src/qtys/" + key
    assert col == tc and (line == tl or (key, line, tl) == ("mod.rs", 77, 833))
    print("R_X86_64_64", key, line, col, "path_equal", path == original, "line_equal", line == tl)
    return key


def predict(obj, start, roles):
    [sec] = [s for s in obj.iter_sections() if s.name.startswith(".text.") and "15update_leverage17" in s.name]
    code = sec.data()
    assert len(code) == ends[start]-start
    print("object", sec.name, code.hex())
    fields = {}
    for off, typ, add, name, dest in relas(obj, sec):
        assert add == -4 and code[off:off+4] == bytes(4)
        if typ == 2:
            key = location(obj, dest, roles)
        else:
            [key] = [k for k in roles if k in name]
            assert typ == (9 if dest is None else 4)
            if typ == 4:
                helper = dest.data()
                va = roles[key]
                print("helper", key, hex(va), "object/target", len(helper), ends[va]-va)
                assert (len(helper), ends[va]-va) == {
                    "get_mut": (794, 205), "hash": (371, 371), "get_index_of": (244, 244)
                }[key]
                print("helper object", helper.hex())
                if len(helper) == ends[va]-va:
                    gaps = set()
                    for h, t, a, symbol, _ in relas(obj, dest):
                        print("helper field", hex(h), describe_reloc_type(t, obj), symbol.split(".Lanon.")[0], a)
                        assert t in (2, 4, 9) and a == -4
                        gaps.update(range(h, h+4))
                    differs = {i for i, (x, y) in enumerate(zip(helper, read(va, len(helper)))) if x != y}
                    print("helper raw differences", len(differs), "outside fields", len(differs-gaps))
                    assert not differs-gaps
        value = struct.pack("<i", roles[key]+add-(start+off))
        print(hex(off), describe_reloc_type(typ, obj), name if typ != 2 else key,
              add, hex(roles[key]), value.hex())
        fields[off] = (key, value)
    assert len(fields) == 13
    return code, fields


def mismatches(code, fields, body):
    assert len(body) == len(code)
    predicted = {off+j: b for off, (_, v) in fields.items() for j, b in enumerate(v)}
    assert len(predicted) == 52
    return [i for i, b in enumerate(body) if predicted.get(i, code[i]) != b]


def compare(start, code, fields, roles):
    body = read(start, len(code))
    print("target", body.hex())
    ins = decode(body, start)
    branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)]
    assert all(i.operands[0].type == X86_OP_IMM and ref(i) in ins for i in branches)
    print("instructions", len(ins), "internal branches", len(branches))
    seen = set()
    for i in ins.values():
        if i.mnemonic == "call" or (i.mnemonic == "lea" and i.operands[-1].mem.base == X86_REG_RIP):
            show(i)
            off = i.address-start+(i.imm_offset or i.disp_offset)
            assert roles[fields[off][0]] == ref(i)
            seen.add(off)
    assert seen == fields.keys()
    raw = [i for i, (a, b) in enumerate(zip(code, body)) if a != b]
    print("raw differences", len(raw), raw)
    assert len(raw) == 46 and not mismatches(code, fields, body)
    print("799 ordinary + 52 predicted bytes agree")
    for off in fields:
        corrupt = bytearray(body)
        corrupt[off] ^= 1
        assert mismatches(code, fields, corrupt) == [off]
    [off] = [o for o, (k, _) in fields.items() if k == "mod.rs"]
    wrong = struct.pack("<i", roles["impl_ntl.rs"]-4-start-off)
    bad = mismatches(code, {**fields, off: ("impl_ntl.rs", wrong)}, body)
    assert bad and all(off <= i < off+4 for i in bad)
    # Same exact Location contents can be emitted at multiple addresses.
    loc = roles["mod.rs"]
    shape = read(loc+8, 16)
    n = struct.unpack_from("<Q", shape)[0]
    path = read(dyn[loc], n)
    data = elf.get_section_by_name(".data.rel.ro")
    lo, hi = data["sh_addr"], data["sh_addr"] + data["sh_size"]
    matches = sorted(va for va, ptr in dyn.items() if lo <= va <= hi-24
                     and read(va+8, 16) == shape and read(ptr, n) == path)
    assert loc in matches and len(matches) > 1
    for va in matches:
        alternative = struct.pack("<i", va-4-start-off)
        assert bool(mismatches(code, {**fields, off: ("mod.rs", alternative)}, body)) == (va != loc)
    print("identical mod.rs locations", [hex(v) for v in matches], "only peer placement agrees")
    print("13 corrupted inputs rejected, sibling addition substitution differs at", bad)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("requires assertions")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(image).hexdigest() == SHA
    print(SHA, "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(image))
    sections = [(s["sh_addr"], s.data()) for s in elf.iter_sections()
                if s.name in (".text", ".rodata", ".data.rel.ro")]
    dyn = {off: add for off, typ, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}
    ends = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}
    for va in (0x4203320, 0x4473d10, 0x4483500, 0x44831a0, 0x4524e40, 0x1680cbf):
        print("FDE", hex(va), hex(ends[va]))
    start, roles = peers()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--release", "-q", "--locked",
                        "--offline", "--target-dir", out, "-p", "leverage_update_l1", "--",
                        "--emit=obj"], cwd=SRC, check=True)
        [path] = Path(out).glob("release/deps/leverage_update_l1-*.o")
        code, fields = predict(ELFFile(io.BytesIO(path.read_bytes())), start, roles)
    compare(start, code, fields, roles)
