"""Follow the three token bounds exits in the actual linked caller probe."""
import hashlib
import struct
import sys
from elftools.elf.elffile import ELFFile

assert __debug__
node = ELFFile(open("artifacts/node/115/hl-node", "rb"))
node.stream.seek(0)
assert hashlib.file_digest(node.stream, "sha256").hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
exe = ELFFile(open(sys.argv[1], "rb"))


def read(elf, va, n):
    pos, = elf.address_offsets(va, n)
    elf.stream.seek(pos)
    result = elf.stream.read(n)
    assert len(result) == n
    return result


def relative(elf):
    return {va: add for va, typ, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if typ == 8}


target, built = map(relative, (node, exe))
symbols = list(exe.get_section_by_name(".symtab").iter_symbols())


def symbol(key):
    s, = [s for s in symbols if key in s.name]
    return s["st_value"], s["st_size"]


def dest(pc, buf, field):
    return pc + field + 4 + struct.unpack_from("<i", buf, field)[0]


def pair(frame, start, size, key, fields):
    off, n = struct.unpack("<iI", read(node, frame + 8, 8))
    addr, length = symbol(key)
    assert frame + 8 + off == start and n == length == size
    x, y = read(node, start, n), read(exe, addr, n)
    mask = {i for f in fields for i in range(f, f+4)}
    diff = [i for i in range(n) if x[i] != y[i]]
    print(key, hex(frame), hex(start), hex(addr), n, "raw", n-len(diff),
          "fields", fields, "diff", diff)
    print(x.hex(), y.hex())
    assert set(diff) <= mask
    return [(dest(start, x, f), dest(addr, y, f)) for f in fields]


def follow(slots, expected, name):
    t, b = slots
    print("RELATIVE", hex(t), hex(target[t]), hex(b), hex(built[b]), name)
    assert (target[t], built[b]) == (expected, symbol(name)[0])


if __name__ == "__main__":
    locations = set()
    for va, n in [(0x51fbe10,344), (0x51fc5d0,378), (0x51fc750,405)]:
        addr, size = symbol(f"log_{va:x}")
        assert size == n
        exits = []
        for elf, pc in [(node, va+n-13), (exe, addr+n-13)]:
            code = read(elf, pc, 13)
            assert code[:3] == bytes.fromhex("488d3d") and code[7:9] == b"\xff\x15"
            print(hex(pc), code.hex())
            exits.append((dest(pc, code, 3), dest(pc, code, 9)))
        loc, got = zip(*exits)
        assert loc[0] == 0x64768d8 and got[0] == 0x64df830
        locations.add(loc)
        follow(got, 0x1680c10, "6option13unwrap_failed")
    (t, b), = locations
    for elf, rel, ptr in [(node, target, t), (exe, built, b)]:
        raw = read(elf, ptr, 24)
        length, line, column = struct.unpack_from("<QII", raw, 8)
        path = read(elf, rel[ptr], length)
        print("Location", hex(ptr), raw.hex(), hex(rel[ptr]), path, line, column)
        if elf is node:
            assert (path, line, column) == (b"l1/src/spot_meta.rs",119,33)
        else:
            assert path == b"events.rs" and (line,column) != (119,33)
    msg, panic = pair(0xcc3008,0x1680c10,25,"6option13unwrap_failed",[10,21])
    x, y = read(node,msg[0],43), read(exe,msg[1],43)
    print("message",hex(msg[0]),hex(msg[1]),x,y)
    assert x == y and x.startswith(b"called") and b"Option" in x
    follow(panic,0x1680e60,"9panicking5panic")
    fmt, = pair(0xcc30e8,0x1680e60,18,"9panicking5panic",[14])
    follow(fmt,0x1680e80,"9panicking9panic_fmt")
    for slot in (got[1],panic[1],fmt[1]):
        built[slot] ^= 1
        assert built[slot] not in [symbol(k)[0] for k in
            ("6option13unwrap_failed","9panicking5panic","9panicking9panic_fmt")]
        built[slot] ^= 1
    assert x != y[:-1] + bytes([y[-1]^1])
    print("PASS 3 exits, 31/31 non-displacement bytes, 43/43 message, 3 redirected slots and changed message distinguished")
