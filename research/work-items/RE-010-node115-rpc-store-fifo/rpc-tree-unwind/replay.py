"""#3922 static cleanup unwind comparison, after the tree-release builds."""
import io
import runpy
import struct

from elftools.elf.elffile import ELFFile
from contextlib import redirect_stdout
from pathlib import Path

tree = Path(__file__).parent.parent / "rpc-tree-release"
with redirect_stdout(io.StringIO()) as output:
    d = runpy.run_path(str(tree / "replay.py"))
assert output.getvalue() == (tree / "offline.log").read_text(encoding="utf-8")
lib, old, get = d["lib"], d["old"], d["get"]
print("RE-011 #3922 node115", lib["pin"])
lib["relative"](0x64efa28, 0x5cad7b0)
lib["relative"](0x64df4c0, 0x1680cab)


def relocs(obj, section, kind):
    rel = obj.get_section_by_name(".rela" + section)
    table = obj.get_section(rel["sh_link"])
    result = {}
    for x in rel.iter_relocations():
        assert x["r_info_type"] == kind and x["r_addend"] == 0
        sym = table.get_symbol(x["r_info_sym"])
        assert sym["st_value"] == 0
        name = sym.name or obj.get_section(sym["st_shndx"]).name
        assert x["r_offset"] not in result
        result[x["r_offset"]] = name
    return result


def u32(buf, pos):
    return struct.unpack_from("<I", buf, pos)[0]


def compare(addr, raw, fields, extent):
    target = get(addr, extent)
    out = bytearray(raw)
    for off, value in fields.items():
        struct.pack_into("<i", out, off, value)
    print(hex(addr), "source", raw.hex(), "target", target.hex())
    print("fields", fields, "placed", out.hex())
    if len(raw) != extent:
        assert addr == 0x1336df0 and len(raw) == 112 and extent == 108
        print("unmatched extent", len(raw), extent)
        return
    assert out == target
    for off in [0, *fields]:
        bad = out.copy()
        bad[off] ^= 1
        assert bad != target
    print("equal", extent, "raw equal", sum(a == b for a, b in zip(raw, target)))


def calls(lsda, code, start):
    pos = 4 if lsda[1] == 255 else 5
    assert lsda[:2] in (b"\xff\xff", b"\xff\x9b") and lsda[pos-2] == 1
    end = pos + lsda[pos-1]

    def leb():
        nonlocal pos
        value = shift = 0
        while pos < end:
            b = lsda[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7
        raise ValueError("short LSDA")

    ins = {i.address: i for i in lib["cs"].disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    pads = {}
    while pos < end:
        offset, size, pad, action = (leb() for _ in range(4))
        lo = start + offset
        hi = lo + size
        dest = start + pad if pad else 0
        assert lo in ins and (hi in ins or hi == start + len(code))
        assert not dest or dest in ins
        print("site", hex(lo), hex(hi), hex(dest), action)
        for pc, i in ins.items():
            if i.mnemonic == "call" and lo <= pc < hi:
                assert pc not in pads
                print(hex(pc), i.bytes.hex(), i.op_str, "pad", hex(dest), action)
                if dest:
                    pads[pc] = (dest, action)
                    if action:
                        j = ins[dest]
                        assert action == 1 and j.bytes[:2] == b"\xff\x15"
                        assert dest + 6 + struct.unpack_from("<i", j.bytes, 2)[0] == 0x64df4c0
                    elif start in (0x51dda90, 0x524e570):
                        assert ins[dest].mnemonic == "ud2"
    return pads


def check(unit, token, va, length, expected, mismatch=False):
    obj = old["units"][unit]
    name, _, _ = old["extract"](unit, token, length)
    record, code = lib["body"](va, va+length)
    f, c, a = (record[k] for k in ("fde", "cie", "lsda"))
    assert c == 0x103d604
    frames = obj.get_section_by_name(".eh_frame").data()
    rel = relocs(obj, ".eh_frame", 2)
    off, = [k-8 for k, v in rel.items() if v == ".text." + name]
    section = ".gcc_except_table." + name
    assert rel[off+17] == section
    cie = off + 4 - u32(frames, off+4)
    assert rel[cie+19] == "DW.ref.rust_eh_personality"
    assert relocs(obj, ".data.DW.ref.rust_eh_personality", 1) == {0: "rust_eh_personality"}
    assert u32(frames, cie) == 28
    assert {k-cie for k in rel if cie <= k < cie+32} == {19}
    assert u32(frames, cie+19) == 0
    compare(c, frames[cie:cie+32], {19: 0x64efa28-c-19}, 32)
    raw = frames[off:off+4+u32(frames, off)]
    assert {k-off for k in rel if off <= k < off+len(raw)} == {8, 17}
    assert u32(raw, 8) == u32(raw, 17) == 0
    assert u32(raw, 12) == length and raw[16] == 4
    assert (len(raw) != 4+u32(get(f, 4), 0)) == mismatch
    compare(f, raw, {4: f+4-c, 8: va-f-8, 17: a-f-17}, 4+u32(get(f, 4), 0))
    table = obj.get_section_by_name(section).data()
    assert obj.get_section_by_name(".rela"+section) is None
    compare(a, table, {}, len(table))
    assert calls(table, code, va) == expected
    # A valid instruction boundary can still be the wrong cleanup route.
    if va == 0x4df7f70:
        assert table[8:10] == bytes.fromhex("e404")
        swapped = table[:8] + bytes.fromhex("df04") + table[10:]
        with redirect_stdout(io.StringIO()):
            changed = calls(swapped, code, va)
        assert changed == expected | {0x4df8086: (0x4df81cf, 0)}
        assert changed != expected
        print("wrong valid landing pad rejected")
    damaged = bytearray(table)
    damaged[5 if table[1] == 255 else 6] ^= 1
    assert damaged != get(a, len(table))
    print("pads verified", len(expected))


for case in [
    (2, "cleanup..Parent", 0x57e26f0, 443,
     {0x57e2762: (0x57e288b, 0), 0x57e2898: (0x57e28a5, 1)}),
    (2, "cleanup..Timeout", 0x57e1d60, 272,
     {0x57e1df6: (0x57e1e53, 0), 0x57e1e5d: (0x57e1e6a, 1)}),
    (3, "cleanup..Parent", 0x4df7f70, 659,
     {0x4df8086: (0x4df81d4, 0), 0x4df80a3: (0x4df81cf, 0),
      0x4df81db: (0x4df81fd, 1), 0x4df81ea: (0x4df81f7, 1)}),
    (1, "dying_next", 0x51dda90, 938, {0x51dde23: (0x51dde38, 0)}),
    (1, "BTreeMap", 0x524e570, 849, {0x524e8b7: (0x524e8bf, 0)}),
]:
    check(*case, mismatch=case[2] == 0x524e570)

# Retaining the timeout tree changes the layout of the object frame section.
path, = Path("work/i3922/timeout-tree").glob("cleanup.cleanup.*-cgu.1.rcgu.o")
print("timeout-tree", path.name)
prior = old["units"][1]
before = old["extract"](1, "BTreeMap", 849)
extra = ELFFile(io.BytesIO(path.read_bytes()))
old["units"][1] = extra
after = old["extract"](1, "BTreeMap", 849)
assert before == after
location = after[2][4][2]
assert relocs(extra, location, 1) == relocs(prior, location, 1) == {0: ".rodata.str1.1"}
assert extra.get_section_by_name(location).data() == prior.get_section_by_name(location).data()
assert extra.get_section_by_name(".rodata.str1.1").data()[:95] == get(0x43a956, 95)
print("identical map text, six relocations and Location")
check(1, "BTreeMap", 0x524e570, 849, {0x524e8b7: (0x524e8bf, 0)})
