"""Place complete signer sort frames and decode cleanup-only call sites."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "signer-sort-allocation"))
from compare import root, main, drift
from check import frames, got, refs, sections, va

got(0x64efa28, 0x5cad7b0)


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def record(buf, start):
    size = 4 + u32(buf, start)
    data = buf[start:start + size]
    assert len(data) == size
    return data


def check(name, address, raw, fields, control):
    target = va(address, len(raw))
    placed = bytearray(raw)
    for i, value in fields:
        struct.pack_into("<i", placed, i, value)
    print(name, hex(address), "raw", raw.hex(), "target", target.hex(), "fields", fields)
    assert placed == target
    print("raw equal / placed equal / total", sum(a == b for a, b in zip(raw, target)),
          len(placed), len(target))
    for offset in [control] + [i for i, _ in fields]:
        bad = placed.copy()
        bad[offset] ^= 1
        assert bad != target
        print("rejected change", hex(address + offset))


def calls(data, base):
    assert data[:3] == b"\xff\xff\x01" and not any(data[4+data[3]:])
    it = iter(data[4:4+data[3]])
    def number():
        value = 0
        for shift in range(0, 35, 7):
            byte = next(it)
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("bad ULEB")
    rows = []
    while True:
        try:
            start = number()
        except StopIteration:
            return rows
        length, pad, action = number(), number(), number()
        assert action == 0
        rows.append((start, length, pad))
        print("call range", hex(base+start), hex(base+start+length),
              "cleanup", hex(base+pad) if pad else "none")


def frame(key, address, cie, table=None, expected=None):
    obj, sym = key
    eh = obj, ".eh_frame"
    data = sections[eh]
    loc, = [i for i, kind, s in refs[eh] if kind == "PC32" and s == ".text."+sym]
    start = loc - 8
    raw = record(data, start)
    end, dest = frames[address]
    assert u32(raw, 12) == end-address == len(sections[key])
    assert u32(raw, 8) == 0 and len(raw) == u32(va(dest, 4), 0)+4
    c = start + 4 - u32(raw, 4)
    header = record(data, c)
    assert u32(header, 4) == 0
    fields = [(4, dest+4-cie), (8, address-dest-8)]
    personality = []
    if table:
        assert (c+19, "PC32", "DW.ref.rust_eh_personality") in refs[eh]
        personality.append((19, 0x64efa28-cie-19))
        assert raw[16] == 4 and u32(raw, 17) == 0
        name = ".gcc_except_table."+sym
        assert (start+17, "PC32", name) in refs[eh]
        fields.append((17, table-dest-17))
        lsda = sections[obj, name]
        check("LSDA", table, lsda, [], 12)
        assert calls(lsda, address) == expected
        damaged = bytearray(lsda)
        damaged[12] ^= 1
        print("changed first landing pad")
        assert calls(damaged, address) != expected
    else:
        assert raw[16] == 0
    check("CIE", cie, header, personality, 9)
    check("FDE", dest, raw, fields, 17+raw[16])


frame(root, 0x3bcb9a0, 0x103d604, 0x2f63ac,
      [(0, 210, 0), (210, 12, 313), (279, 14, 298), (293, 61, 0)])
frame(main, 0x36f4e20, 0x103d604, 0x2be784,
      [(0, 161, 0), (161, 11, 230), (172, 104, 0)])
frame(drift, 0x3e8e7a0, 0xca6ed8)
