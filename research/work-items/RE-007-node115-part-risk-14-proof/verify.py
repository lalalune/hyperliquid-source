"""Offline, read-only ELF comparisons. Run from repository root."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda data: hashlib.sha256(data).hexdigest()
target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-open-interest-cap/tests/display.rs")
items = Path("research/work-items")
wave = items / "RE-001-i3906-foundation-relocations-wave3"
census = json.loads((items / "RE-002-node115-std-census/census.json").read_text(encoding="utf-8"))
old = json.loads((wave / "comparison.json").read_text(encoding="utf-8"))
assert census["target"]["sha256"] == old["target_sha256"] == digest
elf = ELFFile(target.open("rb"))
assert hashlib.file_digest(target.open("rb"), "sha256").hexdigest() == digest
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
print("source", src, sha(src.read_bytes()))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
got = elf.get_section_by_name(".got")
slots = {}
for va, info, dest in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
    if info == 8 and got["sh_addr"] <= va < got["sh_addr"] + got["sh_size"]:
        slots.setdefault(dest, []).append(va)


def read(va, n, name=".text"):
    sec = elf.get_section_by_name(name)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - n
    elf.stream.seek(sec["sh_offset"] + off)
    return elf.stream.read(n)


def frame(addr, size):
    # zR CIE, pcrel sdata4 initial_location
    data = read(addr, size, ".eh_frame")
    length, back, delta, span = struct.unpack_from("<IIiI", data)
    cie = read(addr + 4 - back, 24, ".eh_frame")
    assert length + 4 == size and cie.hex() == "1400000000000000017a5200017810011b0c070890010000"
    start = addr + 8 + delta
    ins = list(md.disasm(read(start, span), start))
    assert ins[-1].address + ins[-1].size == start + span
    print("FDE", hex(addr), hex(start), span, "instructions", len(ins))
    return ins, data, cie


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    ref = i.address + i.size + i.disp
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str, "->", hex(ref))
    return ref


peer, peer_frame, _ = frame(0xcb1b08, 24)
shared_cie = 0xcb1b08 + 4 - struct.unpack_from("<I", peer_frame, 4)[0]
assert peer[0].address == 0x150d0c0
[lea] = [i for i in peer if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")]
descriptor = rip(lea)
cap, _, _ = frame(0xebc50c, 80)
assert cap[0].address == 0x447c620 and cap[-1].address + cap[-1].size == 0x447c7c4
assert sha(read(0x447c620, 420)) == "fd1c8cc52b5258565d840999760c5f23038f249d62056c20febb703c9d4d654c"
for i in cap:
    if i.mnemonic.startswith("j"):
        assert i.operands[0].imm in {j.address for j in cap}


def compare(body, fields, actual):
    # Compare disjoint slices without editing either code image.
    cursor = 0
    for offset, value in fields:
        assert actual[cursor:offset] == body[cursor:offset]
        if actual[offset:offset+4] != value:
            raise ValueError(offset)
        cursor = offset + 4
    assert actual[cursor:] == body[cursor:]


def check(obj, label, call, fde):
    print(label)
    [sec] = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
             ".." + label + "$" in s.name]
    body = sec.data()
    assert len(body) == 51
    print("ET_REL", sec.name, body.hex())
    [xref] = [i for i in cap if i.address == call]
    slot = rip(xref)
    [start] = [a for a, refs in slots.items() if slot in refs]
    print("R_X86_64_RELATIVE", hex(slot), "->", hex(start))
    rel = obj.get_section_by_name(".rela" + sec.name)
    syms = obj.get_section(rel["sh_link"])
    fields = []
    for r in rel.iter_relocations():
        offset, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        sym = syms.get_symbol(r["r_info_sym"])
        if kind == 9:
            [row] = [x for x in census["records"] if x["symbol"] == sym.name]
            helper = row["start"]
            assert sha(read(helper, row["end"] - helper)) == row["target_body_sha256"]
            [address] = slots[helper]
            print("helper", hex(helper), row["target_body_sha256"], "unique GOT", hex(address))
        else:
            assert kind == 2 and sym["st_size"] == 2
            data = obj.get_section(sym["st_shndx"]).data()
            address = descriptor
            assert data[sym["st_value"]:sym["st_value"]+2] == read(address, 2, ".rodata") == b"\xc0\0"
        value = struct.pack("<i", address + add - (start + offset))
        print(offset, "GOTPCREL" if kind == 9 else "PC32", sym.name, add, value.hex())
        fields.append((offset, value))
    assert [off for off, _ in fields] == [12, 31, 42]
    ins, native, cie = frame(fde, 24)
    assert len(ins) == 11 and sum(i.size for i in ins) == len(body)
    assert ins[0].address == start and ins[-1].mnemonic == "ret"
    assert [i.mnemonic for i in ins if i.group(cs.CS_GRP_CALL) or
            i.group(cs.CS_GRP_JUMP) or i.group(cs.CS_GRP_RET)] == ["call", "ret"]
    actual = read(start, len(body))
    print("native", actual.hex())
    compare(body, fields, actual)
    [base] = [x for x in old["records"] if x["start"] == start]
    pos = base["source_offset"]
    before = (wave / "placed.bin").read_bytes()[pos:pos+51]
    assert sha(before) == base["source_body_sha256"]
    diff = [j for j in range(51) if actual[j] != before[j]]
    assert len(diff) == 8
    print("registered differing offsets", diff, "object raw", sum(a == b for a, b in zip(actual, body)),
          "registered 43/51 predicted 51/51")
    unwind = obj.get_section_by_name(".eh_frame").data()
    [rr] = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if obj.get_section(syms.get_symbol(r["r_info_sym"])["st_shndx"]).name == sec.name]
    off = rr["r_offset"]
    assert rr["r_info_type"] == 2 and rr["r_addend"] == 0
    assert cie == unwind[:24] and unwind[off-8:off] == struct.pack("<II", 20, off-4)
    # Shared CIE from the peer, function VA from the cap GOT, FDE site from index.
    prediction = (unwind[off-8:off-4] + struct.pack("<Ii", fde + 4 - shared_cie,
                  start - (fde + 8)) + unwind[off+4:off+16])
    assert prediction == native
    print("predicted FDE 24/24 shared CIE", hex(shared_cie))
    print("CIE equal, FDE object", unwind[off-8:off+16].hex(), "PC32", off, sec.name, "+0",
          "native", native.hex(), "range and CFI equal")
    for offset, _ in fields:
        corrupt = bytearray(actual)
        corrupt[offset] ^= 1
        try:
            compare(body, fields, corrupt)
        except ValueError as error:
            assert error.args == (offset,)
        else:
            raise AssertionError("corrupt relocation accepted")
    print("rejected native bit flips at +12 +31 +42")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp) / "display.o"
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    subprocess.run(rust + ["--edition=2021", "--target=x86_64-unknown-linux-gnu", "-O",
                           "--crate-type=lib", "--emit=obj", src, "-o", path], check=True)
    with path.open("rb") as stream:
        obj = ELFFile(stream)
        check(obj, "Asset", 0x447c734, 0xef8da4)
        check(obj, "Amount", 0x447c760, 0xec4720)
