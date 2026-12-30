"""Trace the HIP-3 caller object's own Once relocations through both methods."""
from pathlib import Path
import re
import sys
import struct

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"resume-tracking"))
from replay import body, compare, data, elf, root, run, section, sha, src

base = Path("research/work-items/RE-001-i3920-hip3-check-and-subdeployers")
flags = "rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=1".split()


def build(fragment):
    deps = root/"target/release/deps"
    deps.mkdir(parents=True)
    ext = (base/"ext.rs").read_text(encoding="utf-8").replace("[u64; 2]", "std::collections::BTreeSet<usize>").replace("0x4d8", "0x4e0")
    text = (base/"hip3_check.rs").read_text(encoding="utf-8")
    start = text.index("#[inline(never)]\npub fn check_4c8")
    text = text[:start]+fragment+"\n"+text[text.index("#[repr(u16)]", start):]
    print(*flags)
    for name, content in [("ext.rs", ext), ("hip3_check.rs", text)]:
        (root/name).write_text(content, encoding="utf-8")
        print(name, sha(content.encode()))
    run(*flags, "--crate-type=rlib", root/"ext.rs", "-o", root/"libext.rlib")
    obj = deps/"coll_lib-once.o"
    run(*flags, "--extern", f"ext={root}/libext.rlib", root/"hip3_check.rs", "--emit=obj", "-o", obj)
    return obj


def trace(obj):
    sections = {}
    for line in run("objdump", "-h", obj).splitlines():
        row = line.split()
        if row and row[0].isdigit():
            off, size = int(row[5], 16), int(row[2], 16)
            sections[row[1]] = obj.read_bytes()[off:off+size]
    links = {}
    for block in run("objdump", "-r", obj).split("RELOCATION RECORDS FOR [")[1:]:
        name, rest = block.split("]:", 1)
        links[name] = [line.split() for line in rest.split("\n\n")[0].splitlines()[2:]]
    rel = run("readelf", "-rW", elf)

    def resolve(slot):
        line, = re.findall(f"^{slot:016x} .*", rel, re.M)
        print(line)
        assert line.split()[2] == "R_X86_64_RELATIVE"
        return int(line.split()[3], 16)

    callers = [n for n in links if "hip3_check_308" in n]
    assert len(callers) == 2
    for name in callers:
        fields = links[name][5:8]
        print(name, fields)
        assert [int(r[0], 16) for r in fields] == [206, 213, 229]
        assert fields[2][2].endswith("4Once4call-0x0000000000000004")
        assert fields == links[callers[0]][5:8]
    table, location = [r[2].split("-")[0] for r in fields[:2]]
    for a in (0x2bee530, 0x54c9810, 0x54c9950):
        raw, ins = body(a)
        assert len(raw) == 308
        for name in callers:
            placed = bytearray(sections[name])
            for (offset, kind, symbol), addr in zip(links[name][3:8],
                    (0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0), strict=True):
                pos = int(offset, 16)
                assert kind in ("R_X86_64_PC32", "R_X86_64_GOTPCREL")
                base_addr = 0x64f01c0 if "LAZY_308" in symbol else addr
                addend = int(re.search(r"([+-]0x[0-9a-f]+)$", symbol)[1], 16)
                assert base_addr+addend+4 == addr
                struct.pack_into("<i", placed, pos, base_addr+addend-a-pos)
            assert placed[174:233] == raw[174:233]
            print("slow path", sections[name][174:233].hex(), placed[174:233].hex())
        chunk = [i for i in ins if 174 <= i.address-a < 233]
        for i in chunk:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        assert [i.address+i.size+i.disp for i in chunk if "rip" in i.op_str] == [
            0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0]
        assert chunk[5].op_str.startswith("rcx,") and chunk[-2].op_str == "esi, 1"
    once = resolve(0x64df9f0)
    assert once == 0x5c87d50
    _, ins = body(once)
    for i in ins:
        if i.address in (0x5c87d61, 0x5c87e40, 0x5c87e44):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert [i.op_str for i in ins if i.address in (0x5c87d61, 0x5c87e40, 0x5c87e44)] == [
        "qword ptr [rbp - 0x50], rcx", "rax, qword ptr [rbp - 0x50]", "qword ptr [rax + 0x20]"]
    assert sections[table] == data[0x63fc250:0x63fc278] == struct.pack("<5Q", 0, 8, 8, 0, 0)
    print(table, sections[table].hex(), links[table])
    assert len(links[table]) == 2
    bound = bytearray(sections[table])
    struct.pack_into("<QQ", bound, 24, resolve(0x63fe268), resolve(0x63fe270))
    assert bound != bound[:24]+bound[32:]+bound[24:32]
    print("resolved", bound.hex(), "swapped callbacks differ")
    for (offset, kind, symbol), off, tag, dest in zip(links[table], (24, 32),
            ("vtable.shim", "call_once_force"), (0x1568980, 0x155fd80), strict=True):
        assert kind == "R_X86_64_64" and int(offset, 16) == off and tag in symbol
        assert resolve(0x63fe250+off) == dest
        candidate = section(symbol)
        assert candidate[2][1][2].endswith("option13unwrap_failed")
        assert candidate[2][2][2].endswith("14panic_poisoned")
        compare(dest, candidate, [0x63fe330, 0x64df830, 0x64dffd0])
        assert sections[symbol] == candidate[1]
        for name, va in [(location, 0x63fe278), (candidate[2][0][2], 0x63fe330)]:
            (pos, kind, ref), = links[name]
            assert int(pos, 16) == 0 and kind == "R_X86_64_64"
            path, add = ref.split("+")
            start = int(add, 16)
            raw = sections[name]
            assert raw == data[va-8192:va-8192+24]
            n = struct.unpack_from("<Q", raw, 8)[0]
            addr = resolve(va)
            assert sections[path][start:start+n] == data[addr:addr+n]
            print(hex(va), raw.hex(), data[addr:addr+n])
    assert (resolve(0x64df830), resolve(0x64dffd0)) == (0x1680c10, 0x5c9d1a0)
    cell, = [n for n in links if "LAZY_308" in n]
    assert sections[cell] == data[0x64ed1c0:0x64ed1e0] == bytes(24)+struct.pack("<Q", 3)
    print(cell, sections[cell].hex(), links[cell])
    assert resolve(0x64f01c0) == 0x1568de0
    return links[cell], sections, links


if __name__ == "__main__":
    cell, _, _ = trace(build((src/"resume.rs").read_text(encoding="utf-8")))
    assert cell[0][2].endswith("String3new")
