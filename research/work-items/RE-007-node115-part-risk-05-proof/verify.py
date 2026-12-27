"""Offline #115 clamp placement proof. Run from the repository root."""
import hashlib
import random
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-finite-ratio-clamp/lib.rs")
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def unique(pool, literal):
    pos = pool.find(literal)
    if pos < 0 or pool.find(literal, pos + 1) >= 0:
        raise ValueError("missing or ambiguous literal")
    return pos


def decode(data, start):
    instructions = list(MD.disasm(data, start))
    assert sum(i.size for i in instructions) == len(data)
    return instructions


def compare(obj, start, target, ro, frame, cie, fde):
    sym = obj.get_section_by_name(".symtab")
    core, = [s for s in sym.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"
             and "13checked_ratio" in s.name]
    sec = obj.get_section(core["st_shndx"])
    raw = sec.data()
    assert core["st_value"] == 0 and core["st_size"] == len(raw) == len(target)
    print("core", core.name, raw.hex())
    wrapper, = [s for s in obj.iter_sections() if s.name.startswith(".rela.text.")
                and "13project_ratio" in s.name]
    edge, = wrapper.iter_relocations()
    assert edge["r_info_type"] == 9 and sym.get_symbol(edge["r_info_sym"]).name == core.name
    print("project_ratio -> checked_ratio GOTPCREL", edge["r_offset"], edge["r_addend"])
    fields = {}
    for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
        off = r["r_offset"]
        assert r["r_info_type"] == 2 and r["r_addend"] == -4
        s = sym.get_symbol(r["r_info_sym"])
        pool = obj.get_section(s["st_shndx"])
        assert pool.name == ".rodata.cst8"
        literal = pool.data()[s["st_value"]:][:8]
        assert len(literal) == 8
        addr = ro["sh_addr"] + unique(ro.data(), literal)
        value = addr + r["r_addend"] - (start + off)
        fields[off] = struct.pack("<i", value)
        print(f"+{off:#x} PC32 {s.name}-4 {literal.hex()} @{addr:#x} => {value}")
    assert sorted(fields) == [69, 83, 107]
    placed = bytearray(raw)
    for offset, value in fields.items():
        placed[offset:offset + len(value)] = value
    assert placed == target
    print("placed sha256", hashlib.sha256(placed).hexdigest())
    diffs = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
    assert diffs == [i + j for i in sorted(fields) for j in range(4)]
    print("raw differences", diffs)
    verify_fields(target, fields)
    # The first object FDE refers to this function, via a section symbol.
    eh = obj.get_section_by_name(".eh_frame").data()
    rel = obj.get_section_by_name(".rela.eh_frame").get_relocation(0)
    ref = sym.get_symbol(rel["r_info_sym"])
    assert ref["st_shndx"] == core["st_shndx"] and ref["st_value"] == 0
    assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (32, 2, 0)
    assert eh[:24] == cie and len(cie) == 24
    assert struct.unpack_from("<III", eh, 24) == (16, 28, 0)
    assert frame == eh[24:28] + struct.pack("<Ii", fde + 4 - CIE, start - fde - 8) + eh[36:44]
    print("object CIE+FDE", eh[:44].hex(), "PC32 +0x20 .text.checked_ratio+0")
    print("target FDE", frame.hex(), "CIE identical; placed FDE 20/20")
    bad = bytearray(target)
    bad[107] ^= 1
    try:
        verify_fields(bad, fields)
    except ValueError as error:
        assert error.args == (107,)
        print("corrupt second positive reference rejected +0x6b")
    else:
        raise AssertionError("accepted corrupt operand")
    try:
        unique(ro.data() + literal, literal)
    except ValueError:
        print("duplicate literal rejected")
    else:
        raise AssertionError("accepted ambiguous placement")


def verify_fields(data, fields):
    for offset, expected in fields.items():
        if data[offset:offset + 4] != expected:
            raise ValueError(offset)


CIE = 0xca6ed8


def inspect(node, obj):
    def read(section, addr, size):
        s = node.get_section_by_name(section)
        pos = addr - s["sh_addr"]
        assert 0 <= pos <= s["sh_size"] - size
        node.stream.seek(s["sh_offset"] + pos)
        return node.stream.read(size)

    def bounds(fde):
        size, back, delta, length = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
        base = fde + 8 + delta
        assert size >= 16 and read(".eh_frame", fde + 4 - back + 4, 4) == bytes(4)
        print(f"FDE {fde:#x} [{base:#x},{base+length:#x})")
        return base, length

    slots = set()
    for record, sites in [(0xebc66c, [0x44807b9, 0x4480895]), (0x12a651c, [0x44af279])]:
        base, length = bounds(record)
        ins = decode(read(".text", base, length), base)
        for site in sites:
            k, = [n for n, i in enumerate(ins) if i.address == site]
            call = ins[k]
            assert call.bytes[:2] == b"\xff\x15" and call.size == 6
            slots.add(site + call.size + call.disp)
            print(hex(site), *(i.mnemonic + " " + i.op_str for i in ins[k:k+3]))
    slot, = slots
    rel, = [r for r in node.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == slot]
    assert rel["r_info"] == 8
    start = rel["r_addend"]
    print(f"slot {slot:#x} RELATIVE {start:#x}")
    hdr = node.get_section_by_name(".eh_frame_hdr")
    table = hdr.data()
    anchor = hdr["sh_addr"]
    assert table[:4] == bytes.fromhex("011b033b")
    count, = struct.unpack_from("<I", table, 8)
    entries = struct.iter_unpack("<ii", table[12:12 + count * 8])
    fde, = [anchor + ptr for key, ptr in entries if anchor + key == start]
    print("unique unwind lookup", hex(fde))
    base, length = bounds(fde)
    assert base == start == 0x14ca350 and length == 148
    target = read(".text", start, length)
    frame = read(".eh_frame", fde, 20)
    cie = read(".eh_frame", CIE, 24)
    compare(obj, start, target, node.get_section_by_name(".rodata"), frame, cie, fde)
    print("target", target.hex())
    ins = {i.address: i for i in decode(target, start)}
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        assert not i.group(cs.CS_GRP_CALL)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    assert seen == ins.keys()
    for i in ins.values():
        if i.disp or i.mnemonic in ("divsd", "ret") or i.group(cs.CS_GRP_JUMP):
            print(hex(i.address), i.mnemonic, i.op_str or "-")
    print(len(seen), "reachable instructions; no calls; raw 136/148; placed 148/148")


def differential(folder):
    sys.path.insert(0, str(Path("tools").resolve()))
    from node115_finite_ratio_clamp import EPS, INF, SIGN, model

    edges = [0, 1, 2, (1 << 52) - 1, 1 << 52, EPS - 1, EPS, EPS + 1,
             0x3ff0000000000000, 0x4000000000000000, INF - 1, INF,
             INF + 1, INF + (1 << 51) + 7]
    edges += [x | SIGN for x in edges]
    pairs = [(n, d) for n in edges for d in edges]
    rng = random.Random(0x14ca350)
    for _ in range(8192):
        pairs.append((rng.getrandbits(64), rng.getrandbits(64)))
        pairs.append((rng.randrange(INF), rng.randrange(EPS, INF)))
    rows, divisions = [], 0
    for n, d in pairs:
        r = model(n, d)
        divisions += r["division_reached"]
        rows.append(f"{n} {d} {r['status']} {r['xmm0_bits']}\n")
    lib = folder / "libratio.rlib"
    exe = folder / "differential"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes"]
    subprocess.run(rust + ["--crate-type=lib", "--crate-name=ratio", SRC, "-o", lib], check=True)
    subprocess.run(rust + [Path(__file__).with_name("differential.rs"),
                           "--extern", f"ratio={lib}", "-o", exe], check=True)
    count = subprocess.check_output([exe], input="".join(rows), text=True)
    assert int(count) == len(rows) == 17168
    print("integer model vs both Rust projections", len(rows), "pairs", divisions, "divisions")


with tempfile.TemporaryDirectory(dir="work") as tmp, open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
    f.seek(0)
    print("node", SHA, "source", hashlib.sha256(SRC.read_bytes()).hexdigest())
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    path = Path(tmp) / "core.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
                    "--crate-name=node115_finite_ratio_clamp", "--target=x86_64-unknown-linux-gnu",
                    "-O", "-C", "overflow-checks=yes", "--emit=obj", "-o", path, SRC], check=True)
    with path.open("rb") as built:
        inspect(ELFFile(f), ELFFile(built))
    differential(Path(tmp))
