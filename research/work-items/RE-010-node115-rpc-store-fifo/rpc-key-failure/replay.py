"""RPC FIFO ThinLTO error transfers, panic data and unwind linkage."""
import io
import runpy
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

p = Path(__file__).parent
chain = runpy.run_path(str(p.parent / "rpc-key-finish/replay.py"))
base = chain["base"]
get, slots = base["image"].get, base["slots"]
functions = chain["functions"]
path, = sorted(Path("work/i3922/build/target/release/deps").glob("b-*.alloc-*.rcgu.o.rcgu.o"))
obj = ELFFile(io.BytesIO(path.read_bytes()))
for sym in obj.get_section_by_name(".symtab").iter_symbols():
    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_shndx"] != "SHN_UNDEF":
        functions[sym.name] = obj, sym

handler = chain["read"](chain["one"])[1][-1][2]
assert slots[0x64df498][:2] == (8, 0x141e264)
overflow = chain["unique"]("17capacity_overflow")
allocation = chain["unique"]("18handle_alloc_error")
compare = chain["compare"]
total = compare(handler, 0x141e264, [(overflow, 0x64df6b0), (allocation, 0x64df490)])
total += compare(allocation, 0x141e251, [("_RNvCsfLfy6EI15iL_7___rustc26___rust_alloc_error_handler", 0x64df6a8)])
for slot, va in [(0x64df6b0, 0x141e280), (0x64df490, 0x141e251),
                 (0x64df6a8, 0x5c827a0), (0x64df6b8, 0x1680e80)]:
    assert slots[slot][:2] == (8, va)
    print("RELATIVE", hex(slot), hex(va))


def relocations(section):
    rel = obj.get_section_by_name(".rela" + section.name)
    table = obj.get_section(rel["sh_link"])
    for row in rel.iter_relocations():
        symbol = table.get_symbol(row["r_info_sym"])
        if symbol["st_info"]["type"] == "STT_SECTION":
            assert symbol["st_value"] == 0
            dest = obj.get_section(symbol["st_shndx"])
        else:
            dest = symbol
        yield row["r_offset"], row["r_info_type"], row["r_addend"], dest


sec = obj.get_section(functions[overflow][1]["st_shndx"])
raw, edges = chain["read"](overflow)
assert len(raw) == 29
target = base["body"](0x141e280, 29)
print(overflow, raw.hex(), edges)
total += sum(a == b for a, b in zip(raw, target))
placed = bytearray(raw)
message, location, panic = relocations(sec)
assert panic[3].name == "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt"
for row, off, kind, va in [(message, 7, 2, 0x456d73), (location, 14, 2, 0x63f3cf0),
                           (panic, 25, 9, 0x64df6b8)]:
    assert row[:3] == (off, kind, -4) and raw[off:off+4] == bytes(4)
    struct.pack_into("<i", placed, off, va - 4 - off - 0x141e280)
    print("binding", row[3].name, hex(va))
assert placed == target
print("placed", placed.hex(), "failure raw", total, "placed 69/69")
msg, loc = message[3].data(), location[3].data()
assert msg == b"capacity overflow" and msg == get(0x456d73, len(msg))
assert loc == get(0x63f3cf0, 24)
(off, kind, add, pool), = relocations(location[3])
assert (off, kind) == (0, 1)
assert slots[0x63f3cf0][:2] == (8, 0x44a7ae)
ptr, size, line, col = struct.unpack("<QQII", loc)
assert (ptr, size, line, col) == (0, 80, 28, 5)
file = pool.data()[add:add+size]
assert file == get(0x44a7ae, size)
print("panic data", msg.hex(), loc.hex(), file, line, col)
assert file != get(0x44a7af, size)
assert loc != get(0x63f3cf0, 12) + struct.pack("<I", 1) + loc[16:]
print("shifted filename and changed length rejected")


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def unwind(name, start):
    owner, sym = functions[name]
    rel = owner.get_section_by_name(".rela.eh_frame")
    table = owner.get_section(rel["sh_link"])
    r, = [r for r in rel.iter_relocations()
          if table.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
    assert (r["r_info_type"], r["r_addend"]) == (2, 0)
    assert table.get_symbol(r["r_info_sym"])["st_value"] == 0
    buf = owner.get_section_by_name(".eh_frame").data()
    f = r["r_offset"] - 8
    c = f + 4 - u32(buf, f + 4)
    cie = buf[c:c+4+u32(buf, c)]
    fde = buf[f:f+4+u32(buf, f)]
    rec, = [x for x in base["fdes"] if x["start"] == start]
    cf, ff = rec["cie"], rec["fde"]
    native_cie = get(cf, 4+u32(get(cf, 4), 0))
    native_fde = get(ff, 4+u32(get(ff, 4), 0))
    print("unwind", hex(start), hex(cf), hex(ff), cie.hex(), fde.hex(),
          native_cie.hex(), native_fde.hex())
    assert cie == native_cie and b"zR\0" in cie
    assert u32(fde, 8) == 0 and u32(fde, 12) == sym["st_size"]
    assert fde[16] == native_fde[16] == 0
    fixed = bytearray(fde)
    struct.pack_into("<Ii", fixed, 4, ff + 4 - cf, start - ff - 8)
    expected = bytearray(native_fde)
    if start == 0x5963650:
        expected.extend(bytes(4))
        struct.pack_into("<I", expected, 0, len(expected) - 4)
    assert fixed == expected
    for offset in (4, 8, 17):
        damaged = fixed.copy()
        damaged[offset] ^= 1
        assert damaged != expected
    print("lengths", len(fixed), len(native_fde), "exact placed", fixed == native_fde,
          "rejected CIE pointer, PC and CFI changes")


for name, start in [(chain["grow"], 0x57fed30), (chain["grow"], 0x5800210),
                    (chain["one"], 0x5962b60), (chain["finish"], 0x5963650),
                    (handler, 0x141e264), (overflow, 0x141e280), (allocation, 0x141e251)]:
    unwind(name, start)
