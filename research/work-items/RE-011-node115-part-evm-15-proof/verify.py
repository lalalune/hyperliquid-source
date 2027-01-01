"""RE-011 static comparison. Run from checkout root, with assertions enabled."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.common.utils import struct_parse
from elftools.dwarf.structs import DWARFStructs

if not __debug__:
    raise RuntimeError("assertions required")

START = 0x38e3b40
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = Path("src/node115-l1-block-number-precompile")
NODE = Path("artifacts/node/115/hl-node")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compiled(folder):
    obj, = sorted((folder / "release/deps").glob(
        "node115_l1_block_number_precompile.node115_l1_block_number_precompile.*-cgu.0.rcgu.o"))
    elf = ELFFile(io.BytesIO(obj.read_bytes()))
    section = elf.get_section_by_name
    text, = [s.name for s in elf.iter_sections()
             if s.name.startswith(".text.") and "15l1_block_number17h" in s.name]
    table = ".gcc_except_table." + text[6:]

    def relocs(name):
        rela = section(".rela" + name)
        syms = elf.get_section(rela["sh_link"])
        for r in rela.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            label = sym.name or elf.get_section(sym["st_shndx"]).name
            yield r["r_offset"], r["r_info_type"], label, r["r_addend"]

    eh = section(".eh_frame").data()
    refs = list(relocs(".eh_frame"))
    pc, = [r[0] for r in refs if r[2] == text]
    f = pc - 8
    c = f + 4 - int.from_bytes(eh[f+4:f+8], "little")
    assert [r for r in refs if c <= r[0] < f+80] == [
        (c+19, 2, "DW.ref.rust_eh_personality", 0),
        (pc, 2, text, 0), (f+17, 2, table, 0)]
    assert list(relocs(".data.DW.ref.rust_eh_personality")) == [
        (0, 1, "rust_eh_personality", 0)]
    assert section(".rela" + table) is None
    return (section(text).data(), list(relocs(text)), eh[c:f], eh[f:f+80],
            section(table).data(), refs[-3:])


def cleanup(data, calls):
    assert data[:4] == bytes.fromhex("ffff0110") and len(data) == 20
    stream = io.BytesIO(data[4:])
    uleb = DWARFStructs(True, 32, 8).Dwarf_uleb128("")
    rows = []
    end = 0
    while stream.tell() < 16:
        start, size, pad, action = (struct_parse(uleb, stream) for _ in range(4))
        assert start == end and size and action == 0
        end = start + size
        rows.append((start, end, pad))
    assert end == 429
    # The unwinder uses the instruction before the return PC.
    protected = [(call.address, pad) for call in calls for lo, hi, pad in rows
                 if lo <= call.address + call.size - START - 1 < hi and pad]
    if protected != [(0x38e3cca, 0x192)]:
        raise ValueError(protected)
    return rows


def compare(result):
    code, rel, cie, frame, table, refs = result
    b = NODE.read_bytes()
    assert sha(b) == PIN
    print("node", PIN, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(io.BytesIO(b))
    for name in (".eh_frame_hdr", ".eh_frame", ".gcc_except_table"):
        sec = elf.get_section_by_name(name)
        assert sec["sh_addr"] == sec["sh_offset"]
    h = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    assert b[h:h+4].hex() == "011b033b"

    def i(a):
        return struct.unpack_from("<i", b, a)[0]

    def entry(n):
        pos = h + 12 + n * 8
        return h + i(pos), h + i(pos+4)

    # Predict both ends from the adjacent records before reading this FDE.
    _, prev = entry(61815)
    _, nxt = entry(61817)
    f = prev + 4 + i(prev)
    assert f + len(frame) == nxt and entry(61816) == (START, f)
    c = prev + 4 - i(prev+4)
    assert c == nxt + 4 - i(nxt+4)
    assert b[nxt+16] == 4
    lsda = nxt + 17 + i(nxt+17) - len(table)
    print("peer placement", hex(prev), hex(f), hex(nxt), "CIE", hex(c), "LSDA", hex(lsda))
    assert len(cie) == 32 and cie[19:23] == bytes(4)
    assert cie[:19] == b[c:c+19] and cie[23:] == b[c+23:c+32]
    personality = c + 19 + i(c+19)
    print("object CIE", cie.hex(), "shared target", b[c:c+32].hex())
    print("object FDE", frame.hex(), "target", b[f:f+80].hex())
    print("object LSDA", table.hex(), "target", b[lsda:lsda+20].hex())
    for off, kind, name, add in refs:
        print("eh_frame", hex(off), "R_X86_64_PC32", name, add)
    print("DW.ref.rust_eh_personality +0 R_X86_64_64 rust_eh_personality +0")
    expected = b[f:f+80]
    assert frame[:4] == struct.pack("<I", 76) and frame[12:17] == struct.pack("<IB", 429, 4)
    # Compare scalar link expressions, retaining the original object unmodified.
    assert frame[:4] == expected[:4] and frame[12:17] == expected[12:17]
    assert frame[21:] == expected[21:]
    for off, value in [(4, f+4-c), (8, START-f-8), (17, lsda-f-17)]:
        assert i(f+off) == value
        print("FDE field", off, value)
    assert table == b[lsda:lsda+20]
    print("FDE raw equal", sum(a == z for a, z in zip(frame, expected)), "/80",
          "link-checked 80/80 LSDA raw 20/20")
    print("object text", code.hex())
    sec = elf.get_section_by_name(".text")
    pos = START - sec["sh_addr"] + sec["sh_offset"]
    body = b[pos:pos+429]
    assert len(code) == 429
    diff = {k for k in range(429) if code[k] != body[k]}
    assert len(rel) == 11 and diff == {k for off, *_ in rel for k in range(off, off+4)}
    print("text raw 385/429", sha(body))
    for off, kind, name, add in rel:
        assert kind == (4 if off == 0x1a9 else 9) and add == -4
        print(hex(off), "R_X86_64_PLT32" if kind == 4 else "R_X86_64_GOTPCREL", name, add)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(cs.disasm(body, START))
    assert sum(x.size for x in ins) == 429
    calls = [x for x in ins if x.mnemonic == "call"]
    for x in ins:
        if 0x38e3ba5 <= x.address < 0x38e3bd0 or x.address >= 0x38e3cb0:
            print(hex(x.address), x.bytes.hex(), (x.mnemonic + " " + x.op_str).rstrip())
    assert [x.op_str for x in ins if x.address in (0x38e3bb3, 0x38e3bca)
            and x.mnemonic == "je"] == ["0x38e3cb0", "0x38e3cc0"]
    assert any(x.address == START+0x192 and x.op_str == "r14, rax" for x in ins)
    slots = {0x646e638: START, personality: 0x5cad7b0}
    for off, label, dest in [(0x6c, "_rjem_malloc", 0x6355830),
                             (0x83, "_rjem_malloc", 0x6355830),
                             (0x17c, "raw_vec12handle_error", 0x141e264),
                             (0x18c, "raw_vec12handle_error", 0x141e264),
                             (0x1a1, "_rjem_sdallocx", 0x635de30)]:
        assert any(r[0] == off and label in r[2] for r in rel)
        slot = START + off + 4 + i(pos+off)
        slots[slot] = dest
        print("xref", hex(START+off-2), label, hex(slot))
    assert rel[-1][2] == "_Unwind_Resume" and calls[-1].op_str == "0x63f0a50"
    assert "_Unwind_Resume@plt" in subprocess.check_output(
        ["objdump", "-d", "--start-address=0x38e3ce8", "--stop-address=0x38e3ced", NODE],
        text=True)
    dyn = elf.get_section_by_name(".rela.dyn")
    assert dyn["sh_entsize"] == 24
    found = {a: d for a, typ, d in struct.iter_unpack("<QQq", dyn.data())
             if typ == 8 and a in slots}
    assert found == slots
    for a, d in sorted(found.items()):
        print("R_X86_64_RELATIVE", hex(a), hex(d))
    print("LSDA [start,end),pad", cleanup(table, calls))
    bad = bytearray(b[lsda:lsda+20])
    # Move the protected interval from [384,400) to [368,384).
    bad[5:7] = bad[9:11] = bytes.fromhex("f002")
    bad[15:17] = bytes.fromhex("8003")
    bad[17] += 16
    try:
        cleanup(bad, calls)
    except ValueError as exc:
        assert exc.args[0] == [(0x38e3cba, 0x192)]
        print("rejected shifted cleanup to 0x38e3cba", bad.hex())
    else:
        raise AssertionError("accepted first error in place of second")


def main():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    results = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--release", "--offline",
                            "--locked", "--lib", "--crate-type", "cdylib", "--manifest-path",
                            CRATE / "Cargo.toml", "--target-dir", tmp, "--", "-C", "save-temps"],
                           check=True)
            results.append(compiled(Path(tmp)))
    assert results[0] == results[1]
    print("two clean builds agree")
    compare(results[0])


if __name__ == "__main__":
    main()
