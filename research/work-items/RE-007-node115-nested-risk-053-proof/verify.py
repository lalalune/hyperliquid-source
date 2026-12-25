"""Static #115 caller placement. No target code is run or rewritten."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

BASE = 0x448b800
LEAF = 0x38b5300
PROBE = Path("research/work-items/RE-007-node115-position-summary")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HELPERS = {
    "15margin_resolver7resolve17h": 0x3c43150,
    "16position_summary11maintenance17h": 0x38b54b0,
    "16position_summary8backstop17h": LEAF,
    "4core6option13unwrap_failed": 0x1680c10,
    "16position_summary17report_saturation17h": 0x4524e40,
}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe.o"
        subprocess.run(["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021",
                        "-C", "opt-level=3", "-C", "overflow-checks=on", "--emit=obj",
                        str(PROBE / "probe.rs"), "-o", out], cwd=ROOT, check=True)
        return out.read_bytes()


def relas(obj, section):
    rel = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], name, r["r_addend"]


def decode(data, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = {i.address: i for i in md.disasm(data, start)}
    check(sum(i.size for i in rows.values()) == len(data), "partial decode")
    return rows


def rip(i):
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM]
    check(mem.base == cs.x86.X86_REG_RIP, "not RIP relative")
    return i.address + i.size + mem.disp


def locate(ro, start, end):
    # Use only membership, never the expected arm offsets or the mode-3 word.
    words = memoryview(ro.data()).cast("i")
    candidates = []
    for j in range(len(words) - 4):
        p = ro["sh_addr"] + 4*j
        if start <= p + words[j] < end and all(
                start <= p + words[j+k] < end for k in (1, 2, 4)):
            candidates.append(p)
    table, = candidates
    return table


def compare(raw, target, fields, label):
    check(len(raw) == len(target), label + " extent")
    expected = {}
    for off, displacement in fields.items():
        check(0 <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), "RELA storage")
        for j, byte in enumerate(struct.pack("<i", displacement)):
            check(off+j not in expected, "overlap")
            expected[off+j] = byte
    for j, byte in enumerate(target):
        check(expected.get(j, raw[j]) == byte, f"{label} mismatch +{j:#x}")
    return [j for j, byte in enumerate(target) if byte != raw[j]]


def main():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("host: x86_64-unknown-linux-gnu" in version and sys.byteorder == "little", "host")
    print(version.splitlines()[0], "capstone", cs.__version__)
    binary = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(binary) == SHA, "target digest")
    print("node115", SHA)
    elf = ELFFile(io.BytesIO(binary))
    text, ro, data, got, rela = map(elf.get_section_by_name,
        (".text", ".rodata", ".data.rel.ro", ".got", ".rela.dyn"))
    frames = {r["start"]: r["end"] for r in eh_frame_records(binary)[1]}

    def read(section, va, size):
        pos = va - section["sh_addr"]
        check(0 <= pos <= section["sh_size"] - size, "section bounds")
        pos += section["sh_offset"]
        return binary[pos:pos+size]

    def body(va):
        return read(text, va, frames[va]-va)

    dyn = {a: b for a, t, b in struct.iter_unpack("<QQq", rela.data()) if t == 8}

    def slot(va):
        addr, = [a for a, b in dyn.items() if b == va and
                 got["sh_addr"] <= a < got["sh_addr"] + got["sh_size"]]
        print(f"RELATIVE {addr:#x} -> FDE {va:#x}..{frames[va]:#x}")
        return addr

    fold = decode(body(0x3beb980), 0x3beb980)
    call = fold[0x3bebbaf]
    check(call.mnemonic == "call" and rip(call) == slot(BASE), "fold")
    print("fold", hex(call.address), call.bytes.hex())
    table = locate(ro, BASE, frames[BASE])
    print("unique sibling range candidate", hex(table))
    peer = decode(body(0x44a9430), 0x44a9430)
    witness = peer[0x44a9765]
    check(witness.mnemonic == "lea" and peer[0x44a9771].mnemonic == "call"
          and dyn[rip(peer[0x44a9771])] == HELPERS["16position_summary17report_saturation17h"],
          "peer reporter")
    print("peer", hex(witness.address), witness.bytes.hex(), peer[0x44a9771].bytes.hex())

    def location(path, line, column):
        suffix = struct.pack("<QII", len(path), line, column)
        matches = [a for a, b in dyn.items()
                   if data["sh_addr"] <= a <= data["sh_addr"] + data["sh_size"] - 24
                   and ro["sh_addr"] <= b <= ro["sh_addr"] + ro["sh_size"] - len(path)
                   and read(data, a+8, 16) == suffix and read(ro, b, len(path)) == path]
        print(path.decode(), line, column, "copies", len(matches))
        return matches

    position, = location(b"l1/src/clearinghouse/position.rs", 204, 57)
    ntl = rip(witness)
    check(ntl in location(b"l1/src/qtys/impl_ntl.rs", 70, 1), "peer location")
    slots = {key: slot(va) for key, va in HELPERS.items()}
    for path in [PROBE / "probe.rs", Path("src/node115-margin-range/margin-leaf-b/src/lib.rs"),
                 *(Path("src/clearinghouse/src") / (m + ".rs") for m in
                   ("position_summary", "margin_tiers", "margin_user_state", "margin_resolver"))]:
        print(digest((ROOT / path).read_bytes()), path)
    objbytes = build()
    check(objbytes == build(), "unstable builds")
    obj = ELFFile(io.BytesIO(objbytes))
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if "16position_summary7summary17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    code = ".text." + sym.name
    jump = ".rodata." + sym.name
    raw = obj.get_section_by_name(code).data()
    zeros = obj.get_section_by_name(jump).data()
    pc, = [o for o, t, name, a in relas(obj, ".eh_frame") if name == code and t == 2 and a == 0]
    extent, = struct.unpack_from("<I", obj.get_section_by_name(".eh_frame").data(), pc+4)
    check(sym["st_value"] == 0 and sym["st_size"] == extent == len(raw) == frames[BASE]-BASE
          and raw == bytes.fromhex((ROOT / PROBE / "source.hex").read_text()), "registered body")
    print("compiler text", raw.hex())
    print("compiler table", zeros.hex())
    fields = {}
    for off, kind, name, addend in relas(obj, code):
        if kind == 9:
            addr, = [v for key, v in slots.items() if key in name]
        elif kind == 2 and name == jump:
            addr = table
        else:
            check(kind == 2 and name.startswith(".data.rel.ro.") and
                  obj.get_section_by_name(name)["sh_size"] == 24, "location symbol")
            # LEA RDI feeds unwrap, LEA RSI feeds saturation reporting.
            addr = {b"\x48\x8d\x3d": position, b"\x48\x8d\x35": ntl}[raw[off-3:off]]
        check(addend == -4 and off not in fields, "code RELA")
        fields[off] = addr + addend - (BASE + off)
        print("text RELA", hex(off), kind, name, addend, hex(addr))
    entries = {}
    for off, kind, name, addend in relas(obj, jump):
        check(name == code and kind == 2 and off == 4*len(entries), "table RELA")
        entries[off] = BASE + addend - (table + off)
        print("table RELA", hex(off), kind, name, hex(addend), "arm", hex(table+entries[off]))
    check(len(fields) == 9 and len(entries) == 5 and len(zeros) == 20, "field count")

    target = body(BASE)
    actual = read(ro, table, 20)
    for label, src, dst, rel in (("text", raw, target, fields), ("table", zeros, actual, entries)):
        diff = compare(src, dst, rel, label)
        print(label, digest(dst), "raw differences", diff, "placed differences 0")
    print("target table", actual.hex())
    rows = decode(target, BASE)
    edges = [i.operands[0].imm for i in rows.values() if i.group(cs.CS_GRP_JUMP)
             and i.operands[0].type == cs.CS_OP_IMM]
    check(all(x in rows for x in edges + [table+d for d in entries.values()]), "branch boundary")
    print("instructions", len(rows), "direct branches", len(edges))
    dispatch = [i for i in rows.values() if BASE+0x34 <= i.address < BASE+0x47]
    check([i.mnemonic for i in dispatch] == ["movzx", "lea", "movsxd", "add", "jmp"]
          and rip(dispatch[1]) == table, "indexed dispatch")
    for i in dispatch:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    arm = table + entries[12]
    path = list(rows).index(arm)
    sequence = list(rows.values())[path:path+8]
    check([i.mnemonic for i in sequence] == ["mov"]*4 + ["call", "mov", "mov", "call"]
          and dyn[rip(sequence[4])] == 0x3c43150 and dyn[rip(sequence[7])] == LEAF, "mode 3")
    for i in sequence:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    leaf = body(LEAF)
    check(digest(leaf) == "5ea2f03724183fab2501f7608a167962b44a01fc8f5888e74c06dcb6dc0899d0",
          "leaf digest")
    step = decode(leaf, LEAF)[0x38b532d]
    check(step.mnemonic == "call" and step.operands[0].imm == 0x3cd80d0, "tier range")
    print("leaf", digest(leaf), hex(step.address), step.bytes.hex(), step.op_str)

    swapped = actual[:8] + actual[12:16] + actual[8:12] + actual[16:]
    bad = bytearray(target)
    bad[sequence[-1].address-BASE+2] ^= 1
    for label, src, dst, rel in (("swap modes 2/3", zeros, swapped, entries),
                                 ("backstop slot bit", raw, bad, fields),
                                 ("truncate caller", raw, target[:-1], fields)):
        try:
            compare(src, dst, rel, label)
        except ValueError as err:
            print("rejected", err)
        else:
            raise ValueError("accepted " + label)


if __name__ == "__main__":
    main()
