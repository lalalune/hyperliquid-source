"""RE-010 static FDE and call-site comparison. Run with both deque-drop builds."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

family = Path(__file__).resolve().parent.parent
nav = family / "tree-navigation"
with contextlib.redirect_stdout(io.StringIO()) as log:
    n = runpy.run_path(str(nav / "replay.py"))
assert log.getvalue() == (nav / "trace.txt").read_text()
base = n["base"]
image = n["image"]
print("RE-010 #115", base["digest"], "probe", base["sha"](base["expected"]))

def object_frame(root, name):
    found = []
    for obj in sorted(root.glob("main.main*.o")):
        with obj.open("rb") as f:
            elf = n["ELFFile"](f)
            table = elf.get_section_by_name(".gcc_except_table." + name)
            if table is None:
                continue
            data = elf.get_section_by_name(".eh_frame").data()
            rel = elf.get_section_by_name(".rela.eh_frame")
            symtab = elf.get_section(rel["sh_link"])
            refs = {}
            for r in rel.iter_relocations():
                sym = symtab.get_symbol(r["r_info_sym"])
                if sym["st_info"]["type"] == "STT_SECTION":
                    refs[r["r_offset"]] = (elf.get_section(sym["st_shndx"]).name,
                                           r["r_info_type"], r["r_addend"])
            pos, = [k for k,v in refs.items() if v == (table.name, 2, 0)]
            assert refs[pos-9] == (".text."+name, 2, 0)
            found.append((data, pos-17, table.data()))
    result, = found
    return result

def frame(data, pos, addr, size, lsda):
    length, delta, pc, extent, aug, displacement = struct.unpack_from("<IIiIBi", data, pos)
    cie = pos+4-delta
    header = data[cie:cie+32]
    assert header[:19].hex() == "1c00000000000000017a504c5200017810079b"
    assert header[23:].hex() == "1b1b0c070890010000"
    assert extent == size and aug == 4 and length >= 17
    if addr:
        assert pos+8+pc == addr and pos+17+displacement == lsda
    else:
        assert pc == displacement == 0
    body = data[pos:pos+4+length]
    print("CIE", hex(cie), header.hex(), "FDE", hex(pos), body.hex())
    return body

def rows(data):
    assert data[:3] == b"\xff\xff\x01" and data[3] < 128
    stream = iter(data[4:4+data[3]])
    assert len(data) >= 4+data[3]
    def uleb(first):
        val, shift = first & 127, 7
        while first & 128:
            first = next(stream)
            val |= (first & 127) << shift
            shift += 7
        return val
    result = []
    for first in stream:
        start = uleb(first)
        result.append((start, start+uleb(next(stream)), uleb(next(stream)), next(stream)))
    print("LSDA", data.hex(), result)
    return result

def compare(name, addr, offset, lsda):
    a,b = [object_frame(base[k], name) for k in ("a","b")]
    assert a == b
    data, pos, table = a
    obj = base["symbols"][name][0]
    size = base["ends"][addr]-addr
    print(name, "object PC32 fields", hex(pos+8), hex(pos+17))
    original = frame(data, pos, 0, len(obj), 0)
    linked = frame(base["data"], 0xca6ed8+offset, addr, size, lsda)
    target = image.get(lsda, 4+image.get(lsda+3,1)[0])
    print("target", hex(addr), hex(lsda))
    return original, linked, table, target

def mutations(data, expected):
    return sum(data[:i]+bytes([v ^ (1<<j)])+data[i+1:] != expected
               for i,v in enumerate(data) for j in range(8))

if __name__ == "__main__":
    addr = 0x244b6e0
    a,b,x,y = compare(n["name"], addr, 0x4669b4, 0x21b944)
    assert x == y and rows(x) == [(0,908,0,0),(908,921,936,0),(921,938,0,0)]
    assert len(a) == len(b) == 80
    diffs = [i for i in range(80) if a[i]!=b[i]]
    print("raw FDE differences", diffs)
    assert a[21:] != b[21:]
    index = a.index(bytes.fromhex("035d03"),21)
    assert a[21:index+1] == b[21:index+1] and a[index+3:] == b[index+3:]
    assert a[index-14:index].hex().endswith("83078c068d058e048f038602")
    for code, fde, start in [(n["raw"],a,868),(n["body"],b,701)]:
        assert fde[index] == 3 and 11+int.from_bytes(fde[index+1:index+3],"little") == start+4
        assert code[start:start+15].hex() == "4883c4085b415c415d415e415f5dc3"
        assert code[936:] == code[921:923] == b"\x0f\x0b"
        assert code[915:917] == code[930:932] == b"\xff\x15"
        for i in n["decoder"].disasm(code,addr):
            if i.address-addr in range(start,start+15) or i.address-addr>=908:
                print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    adjusted = bytearray(a)
    struct.pack_into("<H",adjusted,index+1,701+4-11)
    print("CFI after epilogue placement", adjusted[21:].hex())
    assert adjusted[21:] == b[21:] and mutations(x,y) == 160
    assert mutations(bytes(adjusted[21:]),b[21:]) == 472
    print("LSDA exact 20/20, rejected 160 flips. CFI placed 59/59, rejected 472 flips")
