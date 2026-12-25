"""RE-008: scratch cleanup reached from the signer projection."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-dispatch"))
import struct
from check import frames, drift
from check import (body, child, cmp_slot, compare, copy_slot, find, got,
                   quick, refs, resume, sections, va)

scratch = child(quick, "small_sort_general_with_scratch")
field, = [i for i,k,t in refs[quick] if "with_scratch" in t]
assert (field, "PLT32", scratch[1]+"-0x0000000000000004") in refs[quick]
a = 0x4381c00
call = 0x42cc3ea
print("source caller size", len(sections[quick]), "source call offset", hex(field-1))
code = body(0x42cbe50)
assert code[0x59a] == sections[quick][field-1] == 0xe8
assert call+5+int.from_bytes(code[0x59b:0x59f], "little", signed=True) == a
print("quicksort edge", hex(call), code[0x59a:0x59f].hex(), scratch[1])
median, = [s for _, _, s in refs[quick] if "median3_rec" in s]
key = find(median.split("-")[0].removeprefix(".text."))
print("median outside comparison", len(sections[key]), len(body(0x43594f0)))
got(0x64dfb58, 0x1686060)
compare(scratch, a, [cmp_slot]*5 + [
    ("panic_on_ord_violation", 0x64dfb58), copy_slot, resume])
obj, sym = scratch
eh = obj, ".eh_frame"
off, = [i-8 for i, kind, s in refs[eh] if kind == "PC32" and s == ".text."+sym]
raw = sections[eh]
print("frame offset, section bytes", off, len(raw))
if len(raw)-off == 88:
    assert int.from_bytes(raw[off:off+4], "little") == 84
    print("rejected terminal frame", raw[off:].hex())
    assert len(sys.argv) == 3 and sys.argv[2] == "negative"
    sys.exit(0)
assert len(sys.argv) == 2
assert len(raw)-off == 84 and off % 8 == 4
print("drift outside comparison", len(sections[drift]), len(body(0x3e8e7a0)))
end, dest = frames[a]
assert dest == 0x129c3d8
cie = off+4-int.from_bytes(raw[off+4:off+8], "little")
assert (cie+19, "PC32", "DW.ref.rust_eh_personality") in refs[eh]
got(0x64efa28, 0x5cad7b0)
table = ".gcc_except_table."+sym
assert (off+17, "PC32", table) in refs[eh]


def place(data, addr, fields):
    target = va(addr, len(data))
    buf = bytearray(data)
    print(hex(addr), "raw", data.hex(), "target", target.hex(), fields)
    for i, value in fields:
        struct.pack_into("<i", buf, i, value)
    assert buf == target
    print("raw / placed / total", sum(x == y for x,y in zip(data,target)), len(buf), len(data))
    for i in [0, len(data)-1] + [i for i,_ in fields]:
        bad = buf.copy()
        bad[i] ^= 1
        assert bad != target
        print("rejected", hex(addr+i))


hdr = 0x103d604
lsda = 0x336068
assert struct.unpack_from("<I", raw, cie)[0] == 28
assert struct.unpack_from("<I", raw, off)[0] == 80
assert struct.unpack_from("<I", va(dest, 4))[0] == 80
assert raw[off+16] == 4
place(raw[cie:cie+32], hdr, [(19, 0x64efa28-hdr-19)])
place(raw[off:], dest, [(4,dest+4-hdr), (8,a-dest-8), (17,lsda-dest-17)])
data = sections[obj, table]
place(data, lsda, [])


def regions(data):
    assert data[:4] == bytes([255,255,1,len(data)-4])
    it = iter(data[4:])
    def read():
        lo = next(it)
        if lo < 128:
            return lo
        hi = next(it)
        assert hi < 128
        return (lo & 127) + 128*hi
    rows = [tuple(read() for _ in range(4)) for _ in range(3)]
    assert not list(it)
    return rows


rows = regions(data)
print("start length cleanup action", rows)
assert rows == [(0,1692,0,0), (1692,6,1700,0), (1698,end-a-1698,0,0)]
bad = bytearray(data)
bad[12] ^= 1
assert regions(bad)[1][2] == 1701
print("rejected shifted pad", hex(a+1701))
