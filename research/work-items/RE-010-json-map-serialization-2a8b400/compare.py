"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A8B400, 1118
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "1f43537a883564b50e84ab6162d2966eaf66143c6f162e9babcf0be76e1d05f1"
RAW = "4c02749fd89d92d2406a26b54e6a3dc06cba72e9f01fb498b2cb79787fc1ec12"
ABS64, PC32, PLT32, RELATIVE, GOTPCREL = 1, 2, 4, 8, 9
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

    def in_section(self, name, va, size):
        header = self.sections[self.names.index(name)]
        assert header[3] <= va and va + size <= header[3] + header[5]
        return self.read(va, size)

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


LOCATION = ".data.rel.ro..Lanon.235cdd01b87af1e1de37f4746a88d82c."
GROW = "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17heb7ec3a078a8a786E"

# Displacement offset -> type, symbol, linked VA (slot for GOTPCREL).
# Every text addend is -4. The two data pointers and FDE use zero.
SITES = {
    0x054: (PC32, LITERAL + "4", 0x604fb8),
    0x061: (PLT32, "key", 0x26077c0),
    0x0a4: (PLT32, "ctx", 0x276a740),
    0x0b9: (PC32, LITERAL + "5", 0x604fbb),
    0x0c6: (PLT32, "key", 0x26077c0),
    0x10d: (PLT32, "cls", 0x2563e90),
    0x122: (PC32, LITERAL + "6", 0x604fbe),
    0x12f: (PLT32, "key", 0x26077c0),
    0x176: (PLT32, "scl", 0x22e6ba0),
    0x18b: (PC32, LITERAL + "7", 0x604fc1),
    0x198: (PLT32, "key", 0x26077c0),
    0x1df: (PLT32, "ftr", 0x28b7980),
    0x1fc: (PLT32, "ust", 0x2b6ec80),
    0x214: (PLT32, "chn", 0x2b6eaa0),
    0x235: (PC32, LITERAL + "8", 0x604fca),
    0x242: (PLT32, "pdl", 0x25a2440),
    0x25a: (PLT32, "ua_r", 0x2b6ec40),
    0x272: (PLT32, "blp", 0x2b6e900),
    0x28a: (PLT32, "qus", 0x2b6e9d0),
    0x2a2: (PLT32, "ctr", 0x2b6ed50),
    0x2ba: (PLT32, "uac", 0x2b6eb70),
    0x2d2: (PLT32, "vlt", 0x2b6ee60),
    0x2ea: (PLT32, "hcm", 0x2b6e830),
    0x302: (PLT32, "pmu", 0x2b6ee20),
    0x31a: (PLT32, "msc", 0x2b6eee0),
    0x335: (PLT32, "aux", 0x2b6eea0),
    0x346: (PLT32, "finish", 0x2b6efb0),
    0x354: (PC32, LITERAL + "0", 0x5f2167),
    0x35b: (PC32, LOCATION + "2", 0x6433bb0),
    0x366: (GOTPCREL, "invalid_state", 0x64df730),
    0x384: (PLT32, GROW, 0x231e050),
    0x3a8: (PLT32, GROW, 0x231e050),
    0x3cf: (PLT32, GROW, 0x231e050),
    0x3f3: (GOTPCREL, "syntax", 0x64e0b08),
    0x41a: (PLT32, GROW, 0x231e050),
    0x441: (PLT32, GROW, 0x231e050),
    0x454: (PC32, LOCATION + "3", 0x644a978),
    0x45a: (GOTPCREL, "add_overflow", 0x64df520),
}

GOT = {0x64df730: 0x1680e60, 0x64e0b08: 0x5c54800, 0x64df520: 0x1681da0}
LOCATIONS = {0x6433bb0: (664, 42), 0x644a978: (2022, 9)}
PATH_VA = 0x449ad3
SOURCE = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
STRINGS = {
    0x604fb8: b"ctx", 0x604fbb: b"cls", 0x604fbe: b"scl", 0x604fc1: b"ftr",
    0x604fca: b"pdl", 0x5f2167: b"internal error: entered unreachable code",
}


def verify_dynamic(node):
    assert set(GOT) == {va for kind, _, va in SITES.values() if kind == GOTPCREL}
    for slot in GOT:
        assert node.in_section(".got", slot, 8) == bytes(8)
    targets = {**GOT, **dict.fromkeys(LOCATIONS, PATH_VA)}
    header = node.sections[node.names.index(".rela.dyn")]
    assert header[1] == 4 and header[9] == 24
    entries = iter_unpack("<QQq", node.section(".rela.dyn"))
    # Full r_info == 8 also requires a zero symbol index.
    assert sorted(r for r in entries if r[0] in targets) == sorted(
        (slot, RELATIVE, dest) for slot, dest in targets.items())
    print("Verified three GOT slots and two source pointers in .rela.dyn")


def verify_constant(node, obj, name, va):
    index = obj.names.index(name)
    if va in STRINGS:
        literal = STRINGS[va]
        assert obj.sections[index][1:3] == (1, 2)
        assert obj.section(index) == node.in_section(".rodata", va, len(literal)) == literal
    else:
        expected = pack("<QQII", 0, len(SOURCE), *LOCATIONS[va])
        assert obj.sections[index][1:3] == (1, 3)
        assert obj.section(index) == node.in_section(".data.rel.ro", va, 24) == expected
        path = LITERAL + "1"
        source = obj.names.index(path)
        assert list(obj.relas(".rela" + name)) == [(0, ABS64, (path, source, 0, 0), 0)]
        assert obj.sections[source][1:3] == (1, 2)
        assert obj.section(source) == node.in_section(".rodata", PATH_VA, len(SOURCE)) == SOURCE


def verify_frames(node, obj):
    base = node.sections[node.names.index(".eh_frame_hdr")][3]
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]
    callees = {
        0x26077c0: 520, 0x276a740: 812, 0x2563e90: 824, 0x22e6ba0: 870,
        0x28b7980: 870, 0x2b6ec80: 201, 0x2b6eaa0: 201, 0x25a2440: 291,
        0x2b6ec40: 55, 0x2b6e900: 201, 0x2b6e9d0: 201, 0x2b6ed50: 201,
        0x2b6eb70: 201, 0x2b6ee60: 55, 0x2b6e830: 201, 0x2b6ee20: 55,
        0x2b6eee0: 201, 0x2b6eea0: 55, 0x2b6efb0: 330, 0x231e050: 142,
        0x1680e60: 18, 0x5c54800: 121, 0x1681da0: 25,
    }
    direct = {va for kind, _, va in SITES.values() if kind == PLT32}
    assert set(callees) == direct | set(GOT.values())
    assert START + SIZE == 0x2a8b85e
    for pc, expected in {START: SIZE, **callees}.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.in_section(".eh_frame", field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    eh = node.sections[node.names.index(".eh_frame")][3]
    assert base + 4 + unpack_from("<i", header, 4)[0] == eh
    assert fde == eh + 0xd4698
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
    # The caller clears EAX after finish, then jumps to the common epilogue.
    assert node.read(START + 0x34a, 3) == bytes.fromhex("31c0e9")
    assert START + 0x351 + unpack_from("<i", node.read(START + 0x34d, 4))[0] == START + 0x3f7
    # Inferred key and finish helpers write quotes and a closing brace.
    assert node.read(0x26078c6, 4) == bytes.fromhex("c6400102")
    assert node.read(0x26078e9, 4) == bytes.fromhex("c6043022")
    assert node.read(0x2b6f084, 5) == bytes.fromhex("42c604307d")
    for lea, va, key in [
        (0x2b6ec94, 0x604fc4, b"ust"), (0x2b6eab4, 0x604fc7, b"chn"),
        (0x2b6ec48, 0x604fcd, b"uaR"), (0x2b6e914, 0x604fd0, b"blp"),
        (0x2b6e9e4, 0x604fd3, b"qus"), (0x2b6ed64, 0x604fd6, b"ctr"),
        (0x2b6eb84, 0x604fd9, b"uac"), (0x2b6ee68, 0x604fdc, b"vlt"),
        (0x2b6e844, 0x604fdf, b"hcm"), (0x2b6ee28, 0x604fe2, b"pmu"),
        (0x2b6eef4, 0x604fe5, b"msc"), (0x2b6eea8, 0x6053cb, b"aux"),
    ]:
        assert node.read(lea, 3) == bytes.fromhex("488d35")
        assert lea + 7 + unpack_from("<i", node.read(lea + 3, 4))[0] == va
        assert node.in_section(".rodata", va, 3) == key
    print("Key state, quote, closing brace and twelve outlined field keys verified")


def place(obj, node):
    raw = obj.section(TEXT)
    assert len(raw) == SIZE and obj.names.count(TEXT) == 1
    assert obj.sections[obj.names.index(TEXT)][1:3] == (1, 6)  # allocated executable PROGBITS
    table = obj.names.index(".symtab")
    assert obj.sections[table][1] == 2 and obj.sections[table][9] == 24
    definitions = [obj.symbol(table, i) for i in range(len(obj.section(table)) // 24)]
    index, = [i for i, sym in enumerate(definitions) if sym[0] == "serialize"]
    assert definitions[index][1:] == (obj.names.index(TEXT), 0, SIZE)
    assert obj.section(table)[index * 24 + 4] == 0x12  # STB_GLOBAL | STT_FUNC
    assert sorted(obj.names[i] for i, h in enumerate(obj.sections) if h[1] in (4, 9)) == [
        ".rela" + LOCATION + "2", ".rela" + LOCATION + "3",
        ".rela.eh_frame", ".rela.text.serialize"]
    relas = list(obj.relas(".rela.text.serialize"))
    assert [r[0] for r in relas] == list(SITES)
    assert sha256(raw).hexdigest() == RAW
    diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    assert diff == 139
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {diff}/{SIZE} differing bytes")
    placed = bytearray(raw)
    assert len(relas) == 38
    assert [sum(r[1] == k for r in relas) for k in (PLT32, PC32, GOTPCREL)] == [27, 8, 3]
    assert set(STRINGS) | set(LOCATIONS) == {v for k, _, v in SITES.values() if k == PC32}
    for field, kind, sym, addend in relas:
        expected_kind, name, va = SITES[field]
        assert (kind, sym[0], addend) == (expected_kind, name, -4)
        if kind == PC32:
            assert sym[1:] == (obj.names.index(name), 0, 0)
            verify_constant(node, obj, name, va)
            opcode = bytes.fromhex({0x354: "488d3d", 0x35b: "488d15",
                                    0x454: "488d3d"}.get(field, "488d35"))
        else:
            assert sym[1:] == (0, 0, 0)
            opcode = {PLT32: b"\xe8", GOTPCREL: b"\xff\x15"}[kind]
        pc = START + field
        assert raw[field-len(opcode):field] == node.read(pc-len(opcode), len(opcode)) == opcode
        assert raw[field:field+4] == bytes(4)
        # Validate the linked instruction separately. Only S, A and P feed placement.
        assert pc + 4 + unpack_from("<i", node.read(pc, 4))[0] == va
        pack_into("<i", placed, field, va + addend - pc)
    print("Seven .rodata literals and two location records verified in node and object")
    print(f"{len(relas)} RELA fields placed (27 PLT32, 8 PC32, 3 GOTPCREL)")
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
    verify_dynamic(node)
    verify_frames(node, obj)
    verify_writers(node)
    placed = place(obj, node)
    reference = node.in_section(".text", START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    require_match(placed, reference)
    assert sha256(placed).hexdigest() == WINDOW
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x345, "call opcode"), (0x45d, "GOT displacement")]:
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
