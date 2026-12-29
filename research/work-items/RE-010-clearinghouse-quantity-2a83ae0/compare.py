"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A83AE0, 872
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "1740b869cca92bf20b46ea63e21dca780637bf64d29e64faabc5fe0a53664862"
PC32, PLT32, GOTPCREL = 2, 4, 9


def string(table, offset):
    return table[offset:table.index(b"\0", offset)].decode()


class Elf:
    """Only little-endian ELF64 and the section types used below."""

    def __init__(self, path, kind):
        self.data = Path(path).read_bytes()
        assert self.data[:6] == b"\x7fELF\x02\x01"
        assert unpack_from("<HH", self.data, 16) == (kind, 62)
        offset, = unpack_from("<Q", self.data, 40)
        size, count, names = unpack_from("<HHH", self.data, 58)
        assert size == 64 and 0 < names < count
        self.sections = list(iter_unpack("<IIQQQQIIQQ", self.data[offset:offset+size*count]))
        table = self.section(names)
        self.names = [string(table, s[0]) for s in self.sections]

    def section(self, index):
        if isinstance(index, str):
            index = self.names.index(index)
        offset, size = self.sections[index][4:6]
        result = self.data[offset:offset+size]
        assert len(result) == size
        return result

    def read(self, va, size):
        for _, kind, flags, base, offset, length, *_ in self.sections:
            if flags & 2 and kind != 8 and base <= va and va + size <= base + length:
                start = offset + va - base
                return self.data[start:start+size]
        raise ValueError(f"unmapped VA {va:#x}")

    def symbol(self, table, index):
        entry = unpack_from("<IBBHQQ", self.section(table), index * 24)
        name, info, _, section, offset, size = entry
        strings = self.sections[table][6]
        label = self.names[section] if info & 15 == 3 else string(self.section(strings), name)
        return label, section, offset, size

    def relas(self, section):
        index = self.names.index(section)
        header = self.sections[index]
        assert header[1] == 4 and header[9] == 24
        if section == ".rela.plt":
            assert self.names[header[7]] == ".got.plt"
        else:
            assert self.names[header[7]] == section[5:]
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, self.symbol(header[6], info >> 32), addend


def verify_frames(node, obj):
    base = node.sections[node.names.index(".eh_frame_hdr")][3]
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]
    sizes = {
        START: SIZE, 0x2c64870: 4362, 0x44e0810: 842, 0x24cd450: 477,
        0x4479470: 277, 0x446bdd0: 393, 0x3bf4fa0: 378, 0x1680c30: 82,
        0x1680cab: 20, 0x46ef6d0: 58, 0x2a5dd20: 293, 0x43cce10: 293,
    }
    for pc, expected in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    assert fde == node.sections[node.names.index(".eh_frame")][3] + 0x4c84c8
    aug_size, delta = unpack_from("<Bi", node.read(fde + 16, 5))
    lsda = fde + 17 + delta
    assert aug_size == 4 and lsda == 0x255514
    print(f"FDE [{START:#x}, {START+SIZE:#x}), caller, 7 callees and 3 formatters verified")
    table = node.read(lsda, 40)
    assert table[:5] == bytes.fromhex("ff9b21011b")
    assert table[32:] == bytes.fromhex("7f00000000000000")
    fields, value, shift = [], 0, 0
    for byte in table[5:32]:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
        else:
            fields.append(value)
            value = shift = 0
    assert not shift and fields == [
        0, 0x2dc, 0, 0, 0x2dc, 0x25, 0x34d, 0, 0x301, 0x4f, 0, 0,
        0x350, 10, 0x362, 1, 0x35a, 14, 0, 0,
    ]
    assert obj.section(".gcc_except_table.resolve") == table
    print("LSDA 0x255514 matches rustc, cleanup +0x34d and terminate +0x362")


def verify_dynamic(node):
    dynamic = list(iter_unpack("<QQq", node.section(".rela.dyn")))
    relative = {va: add for va, info, add in dynamic if info == 8}
    assert START not in relative.values()
    for slot, dest in [
        (0x64e7160, 0x4479470), (0x64e5078, 0x446bdd0), (0x64e64a0, 0x3bf4fa0),
        (0x64df6a0, 0x1680c30), (0x64df4c0, 0x1680cab), (0x648c5f8, 0x44e0810),
        (0x648c610, 0x46ef6d0), (0x64474a0, 0x2a5dd20), (0x648c5b0, 0x43cce10),
    ]:
        assert relative[slot] == dest
    imports = [(info & 0xffffffff, node.symbol(4, info >> 32)[0], add)
               for va, info, add in dynamic if va == 0x64dfb50]
    assert imports == [(6, "memcmp", 0)]
    for site, opcode, dest in [(0x2c64ad1, b"\xe8", START), (0x63f0a50, b"\xff\x25", 0x64ee178)]:
        assert node.read(site, len(opcode)+4) == opcode + pack("<i", dest-site-len(opcode)-4)
    assert node.read(0x2c64ab3, 6) == bytes.fromhex("41b802000000")
    assert node.read(0x2c64ad6, 10) == bytes.fromhex("6681bc24f0020000a201")
    assert node.read(0x2c64ae6, 8) == bytes.fromhex("488bac2408030000")
    assert [(k, s[0], a) for va, k, s, a in node.relas(".rela.plt")
            if va == 0x64ee178] == [(7, "_Unwind_Resume", 0)]
    for desc, addr, path, line, column in [
        (0x648b990, 0x434c18, b"l1/src/dex_registry/clearinghouses.rs", 11, 29),
        (0x6446ee0, 0x435910, b"l1/src/qtys/mod.rs", 847, 1),
        (0x648ba38, 0x435910, b"l1/src/qtys/mod.rs", 847, 1),
    ]:
        assert relative[desc] == addr and node.read(addr, len(path)) == path
        assert node.read(desc, 24) == pack("<QQII", 0, len(path), line, column)
    print("Direct caller 0x2c64ad1, six GOT slots, panic data and _Unwind_Resume PLT verified")


# Field offsets are relative to resolve. Only these signed RELA fields are placed.
SITES = {
    0x04e: (PLT32, "drop", 0x44e0810),
    0x0b6: (GOTPCREL, "memcmp", 0x64dfb50),
    0x168: (PLT32, "search", 0x24cd450),
    0x21b: (GOTPCREL, "automatic", 0x64e7160),
    0x26f: (GOTPCREL, "available", 0x64e5078),
    0x29d: (GOTPCREL, "allowed", 0x64e64a0),
    0x2df: (PC32, "message", 0x7d3212),
    0x2e6: (PC32, "error", 0x648c5f8),
    0x2ed: (PC32, "location", 0x648b990),
    0x2fd: (GOTPCREL, "unwrap_failed", 0x64df6a0),
    0x306: (PC32, "message", 0x605542),
    0x30d: (PC32, "integer", 0x6447488),
    0x314: (PC32, "location", 0x6446ee0),
    0x324: (GOTPCREL, "unwrap_failed", 0x64df6a0),
    0x32b: (PC32, "message", 0x7d3212),
    0x332: (PC32, "integer", 0x648c598),
    0x339: (PC32, "location", 0x648ba38),
    0x349: (GOTPCREL, "unwrap_failed", 0x64df6a0),
    0x356: (PLT32, "drop", 0x44e0810),
    0x35e: (PLT32, "_Unwind_Resume", 0x63f0a50),
    0x364: (GOTPCREL, "panic_in_cleanup", 0x64df4c0),
}


def verify_symbol(obj, node, sym, role, va):
    name, section, offset, size = sym
    if role == "message":
        assert obj.section(section) == node.read(va, 43) == b"called `Result::unwrap()` on an `Err` value"
    elif role in ("error", "integer"):
        layout = (112, 16) if role == "error" else (0, 1)
        assert obj.section(section) == node.read(va, 32) == pack("<QQQQ", 0, *layout, 0)
        parts = [(p, s[0]) for p, k, s, a in obj.relas(".rela" + name) if k == 1 and a == 0]
        if role == "error":
            assert parts[0][0] == 0 and "drop_in_place" in parts[0][1]
            assert "main..Error" in parts[1][1]
        else:
            assert "TryFromIntError" in parts[0][1]
        assert parts[-1][0] == 24 and "Debug" in parts[-1][1]
    elif role == "location":
        # Source coordinates belong to the independent reconstruction.
        p, length, line, col = unpack_from("<QQII", obj.section(section))
        (field, kind, filename, addend), = obj.relas(".rela" + name)
        assert (field, kind, p, addend) == (0, 1, 0, 0)
        path = obj.section(filename[1]).removesuffix(b"\0")
        assert path.endswith(b"main.rs") and length == len(path) and line and col
    elif role == "drop":
        assert "main..Error" in name and "4drop" in name
    elif role in ("unwrap_failed", "panic_in_cleanup"):
        assert name.endswith(role)
    else:
        assert name == role, (role, name)


def place(obj, node):
    raw = obj.section(".text.resolve")
    assert len(raw) == SIZE
    symbols = obj.names.index(".symtab")
    definitions = [obj.symbol(symbols, i) for i in range(len(obj.section(symbols)) // 24)]
    assert [s[1:] for s in definitions if s[0] == "resolve"] == [
        (obj.names.index(".text.resolve"), 0, SIZE)]
    relas = list(obj.relas(".rela.text.resolve"))
    assert [r[0] for r in relas] == list(SITES)
    for offset, (_, _, address) in SITES.items():
        assert node.read(START + offset, 4) == pack("<i", address - START - offset - 4)
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        required_kind, role, va = SITES[field]
        assert kind == required_kind and addend == -4
        assert raw[field:field+4] == bytes(4)
        verify_symbol(obj, node, sym, role, va)
        # S (or PLT entry / GOT slot) + A - P. Never read a displacement
        # from the reference function to compute the candidate.
        pack_into("<i", placed, field, va + addend - (START + field))
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed, including three panic sites")
    return bytes(placed)


def differences(candidate, reference):
    return [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    objects = (Elf(p, 1) for p in sys.argv[2:])
    obj, = (o for o in objects if ".text.resolve" in o.names)
    verify_frames(node, obj)
    verify_dynamic(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    mismatches = differences(placed, reference)
    print(f"After placement {len(mismatches)}/{SIZE} differing bytes")
    assert not mismatches, mismatches
    for field, label in [(0x4d, "call opcode"), (0xb6, "GOT displacement")]:
        damaged = bytearray(placed)
        damaged[field] ^= 1
        assert differences(damaged, reference) == [field]
        print(f"Rejected one-byte {label} corruption at +{field:#x}")


if __name__ == "__main__":
    main()
