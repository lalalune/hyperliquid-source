"""Run from repository root with Python 3, pyelftools, capstone and rustc 1.95."""
import hashlib
import io
import json
import re
import subprocess
import tempfile
import tomllib
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "revm-context-interface"
WRAPPER, DROP, FREE = 0x5be3cd0, 0x5be3ec0, 0x635de30
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def provenance(raw, elf):
    inv = json.loads((ITEMS / "RE-002-node115-vendor-inventory/inventory.json").read_bytes())
    prov = json.loads((ITEMS / "RE-002-build-provenance/provenance-115.json").read_bytes())
    row, = [r for r in inv["vendored"] if r["directory"] == CRATE]
    fact, = [r for r in prov["facts"] if r["key"] == "crate.z_vendor_dir"
             and r["value"]["dir"] == CRATE]
    assert row["version_in_path"] is fact["value"]["version_in_path"] is None
    hits = list(re.finditer(rb"z_vendor/revm-context-interface/(src/[a-z_/.]+?\.rs)", raw))
    assert sorted(m[1].decode() for m in hits) == sorted(row["source_files"])
    assert len(hits) == fact["evidence"]["occurrences"] == 6
    assert hits[0].start() == int(fact["evidence"]["file_offset"], 16)
    assert b"z_forks/revm-context-interface/" not in raw
    comment = elf.get_section_by_name(".comment").data()
    assert inv["rustc"].encode() in comment and inv["lld"].encode() in comment
    lock = ITEMS / "RE-002-node115-vendor-census/gcc-revm4003/Cargo.lock"
    pkg, = [r for r in tomllib.loads(lock.read_text())["package"] if r["name"] == CRATE]
    assert pkg["version"] == "19.0.3"
    print("reference lock", pkg["version"], pkg["checksum"])
    for m in hits:
        print(hex(m.start()), m[1].decode())


def build(obj, sized):
    args = ["rustc", "+1.95.0", "--crate-type", "lib", "-O", "--emit", "obj"]
    if sized:
        args.extend(["--cfg", "sized_free"])
    subprocess.run([*args, HERE / "layout.rs", "-o", obj], check=True)
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if "Arc" in s.name and "drop_slow" in s.name and s["st_size"]]
    sec = elf.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec.data_size
    rels = elf.get_section_by_name(".rela" + sec.name)
    rel, = rels.iter_relocations()
    name = elf.get_section(rels["sh_link"]).get_symbol(rel["r_info_sym"]).name
    assert rel["r_info_type"] == 9 and rel["r_addend"] == -4
    print("sized_free", sized, sec.data().hex(), "GOTPCREL", rel["r_offset"], name)
    if sized:
        assert name == "_rjem_sdallocx" and rel["r_offset"] == 25
    else:
        assert "rust_dealloc" in name and len(sec.data()) == 33
    return sec.data()


def compare(source, target):
    if len(source) != len(target) or source[:25] != target[:25] or source[29:] != target[29:]:
        raise ValueError("non-relocation mismatch")


def main():
    if not __debug__:
        raise RuntimeError("requires assertions")
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    assert digest(raw) == SHA
    print("RE-002 #3929 node115", SHA)
    elf = ELFFile(io.BytesIO(raw))
    provenance(raw, elf)
    text = elf.get_section_by_name(".text")
    base, data = text["sh_addr"], text.data()
    from elftools.dwarf.callframe import CallFrameInfo
    dwarf = elf.get_dwarf_info()
    eh = dwarf.eh_frame_sec
    frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)

    def body(fde, start, size):
        entry = frames._parse_entry_at(fde - eh.address)
        assert (entry["initial_location"], entry["address_range"]) == (start, size)
        buf = data[start-base:start-base+size]
        print("FDE", hex(fde), hex(start), size, digest(buf))
        return buf

    slots = {r["r_offset"]: r["r_addend"] for r in
             elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}

    def edge(ins, slot, dest):
        assert ins.operands[0].mem.base == X86_REG_RIP
        assert ins.address + ins.size + ins.disp == slot and slots[slot] == dest
        print(hex(ins.address), ins.mnemonic, hex(slot), "RELATIVE", hex(dest))

    callers = [(0x116b584, 0x2a1dd50), (0x1313640, 0x4fb7b60), (0x13136f4, 0x4fb8990)]
    setup = ["mov esi, 0xb", "push 0", "push rax"]
    for fde, start in callers:
        ins = list(MD.disasm(body(fde, start, 3617), start))
        i, = [i for i, op in enumerate(ins) if op.address == start + 0x8cc]
        assert [x.mnemonic + " " + x.op_str for x in ins[i-3:i]] == setup
        assert ins[i].mnemonic == "call" and ins[i+1].mnemonic == "add" and ins[i+1].op_str == "rsp, 0x10"
        edge(ins[i], 0x64e6ff0, WRAPPER)

    wrapper = body(0x13c8fc0, WRAPPER, 143)
    assert digest(wrapper) == "7ff007de92cc101e398af1dfadb78bcbcb4b70d9880da9b99f9bbac2c862e491"
    ops = {x.address-WRAPPER: x for x in MD.disasm(wrapper, WRAPPER)}
    edge(ops[0x1f], 0x64e96d8, 0x5be0aa0)
    edge(ops[0x4a], 0x64e6198, 0x5be0720)
    for off in (0x50, 0x76):
        assert ops[off].mnemonic == "lock dec" and ops[off].op_str == "qword ptr [r14]"
        assert ops[off+4].mnemonic == "jne"
        assert ops[off+4].operands[0].imm == WRAPPER + off + 17
        edge(ops[off+11], 0x64e6cd8, DROP)
    assert digest(body(0xfd9d9c, 0x5be0720, 882)) == (
        "241d6a1c5a19eb30d77ef4abfbc8f6bc6a6bb81e10c31374a3acde79f70a177f")
    target = body(0xfda364, DROP, 30)
    print("target", target.hex())
    assert digest(body(0x102d9c8, FREE, 165)) == (
        "714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61")
    ins = list(MD.disasm(target, DROP))
    assert [x.mnemonic for x in ins] == [
        "mov", "cmp", "je", "lock dec", "jne", "mov", "xor", "jmp", "ret"]
    assert all(ins[i].operands[0].imm == DROP + 29 for i in (2, 4))
    assert ins[5].operands[1].imm == 2064
    assert ins[7].address + ins[7].disp_offset == DROP + 25 and ins[7].disp_size == 4
    edge(ins[7], 0x64df4a0, FREE)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        obj = Path(tmp) / "layout.o"
        stock = build(obj, False)
        source = build(obj, True)
    compare(source, target)
    bad = bytearray(target)
    bad[17] ^= 1
    for label, sample in [("stock", stock), ("size 2065", bad)]:
        try:
            compare(target, sample)
        except ValueError as exc:
            print("rejected", label, exc)
        else:
            raise AssertionError(label)
    print("PASS 30 bytes, 26 exact, 4 GOTPCREL checked separately")


if __name__ == "__main__":
    main()
