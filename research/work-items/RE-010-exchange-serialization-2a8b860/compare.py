"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A8B860, 849
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "d38a01ebb30a94656c68929468fde70ff5c2b273fa62919dcc557a46b3ad74d2"
RAW = "6ff96d093c32df2b05e5922c4f28508220659c3cd9b3690d818e97f75f5b4295"
PC32, PLT32 = 2, 4
TEXT = ".text.serialize"
LITERAL = ".rodata..Lanon.235cdd01b87af1e1de37f4746a88d82c."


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
        if info == 3:  # STT_SECTION has an empty name. Use its full section name.
            assert name == 0
            label = self.names[section]
        else:
            label = string(self.section(strings), name)
        return label, section, offset, size

    def relas(self, section):
        index = self.names.index(section)
        header = self.sections[index]
        assert header[1] == 4 and header[9] == 24
        assert header[6] == self.names.index(".symtab")
        assert header[7] == self.names.index(section[5:])
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, self.symbol(header[6], info >> 32), addend


# Displacement offset -> relocation type, symbol, linked VA. All addends are -4.
SITES = {
    0x030: (PLT32, "map", 0x25e7670),
    0x063: (PLT32, "array", 0x25e7940),
    0x07b: (PC32, LITERAL + "1", 0x604fb8),
    0x088: (PLT32, "key", 0x25e8750),
    0x0a0: (PLT32, "ctx", 0x276a2d0),
    0x0b8: (PC32, LITERAL + "2", 0x604fbb),
    0x0c5: (PLT32, "key", 0x25e8750),
    0x0dd: (PC32, LITERAL + "0", 0x5f6d43),
    0x0ed: (PLT32, "cls", 0x226cbc0),
    0x105: (PC32, LITERAL + "3", 0x604fbe),
    0x112: (PLT32, "key", 0x25e8750),
    0x12e: (PLT32, "scl", 0x22e6790),
    0x146: (PC32, LITERAL + "4", 0x604fc1),
    0x153: (PLT32, "key", 0x25e8750),
    0x16f: (PLT32, "ftr", 0x28b7cf0),
    0x187: (PC32, LITERAL + "5", 0x604fc4),
    0x194: (PLT32, "key", 0x25e8750),
    0x1b0: (PLT32, "ust", 0x2253210),
    0x1cd: (PLT32, "chn", 0x2b71080),
    0x1e9: (PLT32, "pdl", 0x2b70c30),
    0x205: (PLT32, "ua_r", 0x2b70f50),
    0x221: (PLT32, "blp", 0x2b70d60),
    0x23d: (PLT32, "qus", 0x2b70b00),
    0x259: (PLT32, "ctr", 0x2b70aa0),
    0x275: (PLT32, "uac", 0x2b70dc0),
    0x291: (PLT32, "vlt", 0x2b70e20),
    0x2ae: (PLT32, "hcm", 0x2b70b60),
    0x2ca: (PLT32, "pmu", 0x2b71140),
    0x2e5: (PLT32, "msc", 0x2b70a40),
    0x2f6: (PLT32, "aux", 0x2b711e0),
}

STRINGS = {
    0x604fb8: b"ctx", 0x604fbb: b"cls", 0x5f6d43: b"Clearinghouses",
    0x604fbe: b"scl", 0x604fc1: b"ftr", 0x604fc4: b"ust",
}


def verify_frames(node, obj):
    base = node.sections[node.names.index(".eh_frame_hdr")][3]
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]
    callees = {
        0x25e7670: 713, 0x25e7940: 713, 0x25e8750: 1184, 0x276a2d0: 1129,
        0x226cbc0: 935, 0x22e6790: 1027, 0x28b7cf0: 679, 0x2253210: 1957,
        0x2b71080: 192, 0x2b70c30: 290, 0x2b70f50: 298, 0x2b70d60: 92,
        0x2b70b00: 96, 0x2b70aa0: 92, 0x2b70dc0: 96, 0x2b70e20: 295,
        0x2b70b60: 196, 0x2b71140: 145, 0x2b70a40: 92, 0x2b711e0: 131,
    }
    assert set(callees) == {va for kind, _, va in SITES.values() if kind == PLT32}
    for pc, expected in {START: SIZE, **callees}.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    eh = node.sections[node.names.index(".eh_frame")][3]
    assert fde == eh + 0xd46d4
    length, distance = unpack_from("<II", node.read(fde, 8))
    assert length == 56 and fde + 4 - distance == eh
    cie = node.read(eh, 24)
    assert cie[8:12] == b"\x01zR\0" and node.read(fde + 16, 1) == b"\0"
    assert not any(name.startswith(".gcc_except_table") for name in obj.names)
    local = obj.section(".eh_frame")
    assert local[:24] == cie
    assert list(obj.relas(".rela.eh_frame")) == [
        (32, PC32, (TEXT, obj.names.index(TEXT), 0, 0), 0)]
    assert unpack_from("<III", local, 24) == (60, 28, 0)
    # Range, augmentation, all CFA instructions and four final object padding bytes.
    assert local[36:] == node.read(fde + 12, length - 8) + bytes(4)
    print(f"FDE [{START:#x}, {START+SIZE:#x}) and {len(callees)} callee ranges verified")
    print("Matching zR CIE and FDE instructions, no LSDA or exception table for serialize")


def verify_writers(node):
    # MessagePack map and array markers in the two header writers.
    assert node.read(0x25e7687, 2) == b"\x34\xdf"
    assert node.read(0x25e768f, 5) == b"\xbd\x80\0\0\0"
    assert node.read(0x25e7957, 2) == b"\x34\xdd"
    assert node.read(0x25e795f, 5) == b"\xbd\x90\0\0\0"
    # Each outlined field writer loads its own three-byte key.
    for lea, va, key in [
        (0x2b7109f, 0x604fc7, b"chn"), (0x2b70c56, 0x604fca, b"pdl"),
        (0x2b70f6e, 0x604fcd, b"uaR"), (0x2b70d71, 0x604fd0, b"blp"),
        (0x2b70b0f, 0x604fd3, b"qus"), (0x2b70ab1, 0x604fd6, b"ctr"),
        (0x2b70dcf, 0x604fd9, b"uac"), (0x2b70e3e, 0x604fdc, b"vlt"),
        (0x2b70b7f, 0x604fdf, b"hcm"), (0x2b7115e, 0x604fe2, b"pmu"),
        (0x2b70a51, 0x604fe5, b"msc"), (0x2b711fc, 0x6053cb, b"aux"),
    ]:
        assert node.read(lea, 3) in (b"\x48\x8d\x35", b"\x48\x8d\x05")
        assert lea + 7 + unpack_from("<i", node.read(lea + 3, 4))[0] == va
        assert node.read(va, 3) == key
    print("Map and array markers and twelve outlined field keys verified")


def place(obj, node):
    raw = obj.section(TEXT)
    assert len(raw) == SIZE and obj.names.count(TEXT) == 1
    assert obj.sections[obj.names.index(TEXT)][1:3] == (1, 6)  # allocated executable PROGBITS
    table = obj.names.index(".symtab")
    definitions = [obj.symbol(table, i) for i in range(len(obj.section(table)) // 24)]
    index, = [i for i, sym in enumerate(definitions) if sym[0] == "serialize"]
    assert definitions[index][1:] == (obj.names.index(TEXT), 0, SIZE)
    assert obj.section(table)[index * 24 + 4] == 0x12  # STB_GLOBAL | STT_FUNC
    assert sorted(obj.names[i] for i, h in enumerate(obj.sections) if h[1] in (4, 9)) == [
        ".rela.eh_frame", ".rela.text.serialize"]
    relas = list(obj.relas(".rela.text.serialize"))
    assert [r[0] for r in relas] == list(SITES)
    placed = bytearray(raw)
    rodata = node.sections[node.names.index(".rodata")]
    for field, kind, sym, addend in relas:
        expected_kind, name, va = SITES[field]
        assert (kind, sym[0], addend) == (expected_kind, name, -4)
        if kind == PC32:
            assert sym[1:] == (obj.names.index(name), 0, 0)
            literal = STRINGS[va]
            assert rodata[3] <= va and va + len(literal) <= rodata[3] + rodata[5]
            assert node.read(va, len(literal)) == literal
            assert obj.sections[sym[1]][1:3] == (1, 2)  # allocated read-only PROGBITS
            assert obj.section(sym[1]) == literal
            opcode = bytes.fromhex("488d15" if field == 0xdd else "488d35")
        else:
            assert kind == PLT32 and sym[1:] == (0, 0, 0)
            opcode = b"\xe8"
        pc = START + field
        assert raw[field-len(opcode):field] == node.read(pc-len(opcode), len(opcode)) == opcode
        assert raw[field:field+4] == bytes(4)
        # Validate the linked instruction separately. Only S, A and P feed placement.
        assert pc + 4 + unpack_from("<i", node.read(pc, 4))[0] == va
        pack_into("<i", placed, field, va + addend - pc)
    assert sha256(raw).hexdigest() == RAW
    diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    assert diff == 108
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {diff}/{SIZE} differing bytes")
    print("Six .rodata literals verified in node and object")
    print(f"{len(relas)} RELA fields placed (24 PLT32, 6 PC32)")
    return bytes(placed)


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    objects = (Elf(p, 1) for p in sys.argv[2:])
    obj, = (o for o in objects if TEXT in o.names)
    verify_frames(node, obj)
    verify_writers(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    require_match(placed, reference)
    assert sha256(placed).hexdigest() == WINDOW
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x2f5, "call opcode"), (0xdd, "literal displacement")]:
        damaged = bytearray(placed)
        damaged[field] ^= 1
        try:
            require_match(damaged, reference)
        except ValueError as error:
            assert error.args == ([field],)
        else:
            raise AssertionError(f"accepted corruption at +{field:#x}")
        print(f"Rejected one-byte {label} corruption at +{field:#x}")


if __name__ == "__main__":
    main()
