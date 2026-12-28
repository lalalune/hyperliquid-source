"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x448E890, 889
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "6680e3c083ccc1b4a40d2cd8ce9afeb50c07c73782285240b7a3db9e18700e7a"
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
        START: SIZE, 0x35bee20: 267, 0x455c510: 704, 0x44e0810: 842,
        0x4491d50: 4535, 0x4491be0: 363, 0x44917e0: 1021, 0x44e4f90: 48,
        0x46dd7f0: 19, 0x44dbf70: 23, 0x141e3a0: 408, 0x635de30: 165,
    }
    for pc, expected in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    assert fde == node.sections[node.names.index(".eh_frame")][3] + 0x5fe9b8
    aug_size, delta = unpack_from("<Bi", node.read(fde + 16, 5))
    lsda = fde + 17 + delta
    assert aug_size == 4 and lsda == 0x33b3e8
    table = obj.section(".gcc_except_table.resolve")
    # The final byte pads the 27-byte LSDA to a four-byte boundary.
    assert len(table) == 28 and table == node.read(lsda, 28) and table[-1] == 0
    # Omitted LPStart and type table, ULEB128 call-site records, cleanup only.
    assert table[:4] == bytes.fromhex("ffff0117")
    fields, value, shift = [], 0, 0
    for byte in table[4:4+table[3]]:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
        else:
            fields.append(value)
            value = shift = 0
    assert not shift and fields == [
        0, 0x19a, 0, 0, 0x19a, 0x15, 0x354, 0,
        0x1ec, 0x13, 0x33c, 0, 0x1ff, 0x17a, 0, 0,
    ]
    print(f"FDE [{START:#x}, {START+SIZE:#x}) and 11 callee FDEs verified")
    print("LSDA 0x33b3e8 matches rustc, cleanups +0x354 and +0x33c, no local panic call")


def verify_dynamic(node):
    relative = {va: addend for va, info, addend in iter_unpack("<QQq", node.section(".rela.dyn"))
                if info == 8}
    for va, target in [(0x64e7d78, START), (0x64df6e8, 0x141e3a0),
                       (0x64df4a0, 0x635de30), (0x6492f20, 0x7db3eb)]:
        assert relative[va] == target
    for site, opcode, slot in [(0x2c59c08, b"\xff\x15", 0x64e7d78),
                               (0x63f0a50, b"\xff\x25", 0x64ee178)]:
        assert node.read(site, 6) == opcode + pack("<i", slot - site - 6)
    jumps = [(kind, sym[0], add) for va, kind, sym, add in node.relas(".rela.plt")
             if va == 0x64ee178]
    assert jumps == [(7, "_Unwind_Resume", 0)]
    print("Caller 0x2c59c08, formatter and deallocator GOT slots, _Unwind_Resume PLT verified")


# RELA offset -> (type, symbol or role, independently identified node VA).
# PC32 data roles are resolved from the referenced object bytes below.
SITES = {
    0x042: (PLT32, "tree", 0x35bee20),
    0x067: (PLT32, "search", 0x455c510),
    0x0a6: (PC32, "invalid", 0x7d06af),
    0x0c2: (PLT32, "error_drop", 0x44e0810),
    0x0e2: (PLT32, "validate", 0x4491d50),
    0x10a: (PLT32, "check_names", 0x4491be0),
    0x125: (PC32, "prefix", 0x6492f20),
    0x130: (PC32, "str_fmt", 0x46dd7f0),
    0x149: (PC32, "string_fmt", 0x44dbf70),
    0x155: (PC32, "format", 0x433517),
    0x15c: (GOTPCREL, "format_inner", 0x64df6e8),
    0x177: (PC32, "prefix", 0x6492f20),
    0x182: (PC32, "str_fmt", 0x46dd7f0),
    0x1a8: (PC32, "format", 0x433517),
    0x1fb: (PLT32, "build", 0x44917e0),
    0x2c6: (PC32, "invalid", 0x7d06af),
    0x317: (PC32, "wrong_kind", 0x7d2639),
    0x348: (PLT32, "pair_drop", 0x44e4f90),
    0x350: (PLT32, "_Unwind_Resume", 0x63f0a50),
    0x36d: (GOTPCREL, "_rjem_sdallocx", 0x64df4a0),
    0x375: (PLT32, "_Unwind_Resume", 0x63f0a50),
}
LITERALS = {
    "invalid": b"invalid template id",
    "wrong_kind": b"template is not a standalone outcome template",
    "format": b"\xc0\xc0\0",
}
SYMBOL_PARTS = {
    "error_drop": "main..Error$u20$as$u20$core..ops..drop..Drop$GT$4drop",
    "pair_drop": "drop_in_place$LT$$u5b$alloc..string..String$u3b$$u20$2$u5d$$GT$",
    "str_fmt": "Display$GT$3fmt17h126e45726d2d2971E",
    "string_fmt": "Display$GT$3fmt17hdfa2a323fbe53602E",
    "format_inner": "alloc3fmt6format12format_inner",
}


def verify_symbol(obj, node, sym, role, va):
    name, section, offset, size = sym
    if role in LITERALS:
        literal = LITERALS[role]
        assert obj.names[section].startswith(".rodata")
        assert (size or len(obj.section(section))) == len(literal)
        assert obj.section(section)[offset:offset+len(literal)] == literal == node.read(va, len(literal))
    elif role == "prefix":
        assert name.startswith(".data.rel.ro.") and offset == 0
        assert obj.section(section) == node.read(va, 16) == pack("<QQ", 0, 9)
        (field, kind, target, addend), = obj.relas(".rela" + name)
        assert (field, kind, target[2], addend) == (0, 1, 0, 0)
        assert obj.section(target[1]) == b"template:" == node.read(0x7db3eb, 9)
    elif role in SYMBOL_PARTS:
        assert SYMBOL_PARTS[role] in name, (role, name)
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
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        expected, role, va = SITES[field]
        assert kind == expected and addend == -4
        assert raw[field:field+4] == bytes(4)
        verify_symbol(obj, node, sym, role, va)
        # S (or PLT entry / GOT slot) + A - P. Never read a displacement
        # from the reference function to compute the candidate.
        pack_into("<i", placed, field, va + addend - (START + field))
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA placements verified, including both messages, prefix and format bytes")
    return bytes(placed)


class Mismatch(Exception):
    pass


def compare(candidate, reference):
    differences = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if differences:
        raise Mismatch(differences)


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
    compare(placed, reference)
    assert sha256(placed).hexdigest() == WINDOW
    print(f"Placed and target SHA-256 {WINDOW}")
    print(f"0/{SIZE} differing bytes")
    for field, label in [(0x41, "call opcode"), (0x15c, "GOT displacement")]:
        damaged = bytearray(placed)
        damaged[field] ^= 1
        try:
            compare(damaged, reference)
        except Mismatch as exc:
            assert exc.args == ([field],)
            print(f"Rejected one-byte {label} corruption at +{field:#x}")
        else:
            raise AssertionError(f"accepted corrupted {label}")


if __name__ == "__main__":
    main()
