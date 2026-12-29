"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x448EC10, 875
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "bcc69386e39e7b4a6ee5be4c717c9b923830f4c3b02154329ce9c360464c4166"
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
        START: SIZE, 0x448e3b0: 664, 0x4492f10: 817, 0x3ce1b50: 2175,
        0x44e3b70: 628, 0x35bee20: 267, 0x455c510: 704, 0x44e0810: 842,
        0x635de30: 165, 0x1680cab: 20,
    }
    for caller, site in CALLERS.items():
        sizes[caller] = 8544
        assert caller <= site < caller + sizes[caller]
    for pc, expected in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    assert node.read(START + SIZE, 5) == b"\xcc" * 5
    assert fde == node.sections[node.names.index(".eh_frame")][3] + 0x5fea0c
    aug_size, delta = unpack_from("<Bi", node.read(fde + 16, 5))
    lsda = fde + 17 + delta
    assert aug_size == 4 and lsda == 0x33b404

    # Find rustc's FDE by its own PC32 relocations. The linker changes
    # CIE distances and record padding. Check the actual CFA instructions.
    relas = list(obj.relas(".rela.eh_frame"))
    (pc,) = [p for p, k, s, a in relas if (k, s[0], a) == (PC32, ".text.register", 0)]
    assert [(k, s[0], a) for p, k, s, a in relas if p == pc + 9] == [
        (PC32, ".gcc_except_table.register", 0)]
    eh = obj.section(".eh_frame")
    assert unpack_from("<IB", eh, pc + 4) == (SIZE, 4)
    length, = unpack_from("<I", eh, pc - 8)
    assert node.read(fde, 4) == pack("<I", 80)
    cfi = node.read(fde + 21, 63)
    assert eh[pc+13:pc-4+length] == cfi + bytes(length - 80)
    print(f"FDE [{START:#x}, {START+SIZE:#x}), CFI, 9 callee and 3 caller FDEs verified")

    table = obj.section(".gcc_except_table.register")
    assert len(table) == 48 and table == node.read(lsda, 48)
    # Omitted LPStart, indirect pcrel type table, ULEB128 call sites.
    assert table[:5] == bytes.fromhex("ff9b290123")
    fields, value, shift = [], 0, 0
    for byte in table[5:5+table[4]]:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
        else:
            fields.append(value)
            value = shift = 0
    assert not shift and fields == [
        0x25, 0x5c, 0x33e, 0, 0x81, 0xe8, 0, 0,
        0x169, 8, 0x339, 0, 0x1be, 0xf2, 0x33e, 0,
        0x341, 8, 0x365, 1, 0x349, 0x22, 0, 0,
    ]
    assert table[40:] == b"\x7f" + bytes(7)
    print("LSDA 0x33b404 matches rustc, cleanups +0x33e and +0x339, panic in cleanup +0x365")


CALLERS = {0x2c59960: 0x2c5a3e8, 0x55cfe90: 0x55d0918, 0x55d1ff0: 0x55d2a78}


def verify_dynamic(node):
    relative = {va: addend for va, info, addend in iter_unpack("<QQq", node.section(".rela.dyn"))
                if info == 8}
    slot = 0x64e7da8
    assert [va for va, target in relative.items() if target == START] == [slot]
    assert relative[0x64df4a0] == 0x635de30 and relative[0x64df4c0] == 0x1680cab
    # Registry +0x1f8, stack result +0x10, ID +0x380 and template +0x450.
    args = bytes.fromhex("4981c6f8010000 488d7c2410 488d942480030000 488d8c2450040000 4c89f6")
    for site in CALLERS.values():
        assert node.read(site - len(args), len(args)) == args
        assert node.read(site, 6) == b"\xff\x15" + pack("<i", slot - site - 6)
        assert node.read(site + 6, 7) == bytes.fromhex("66817c2410a201")
    plt = 0x63f0a50
    assert node.read(plt, 6) == b"\xff\x25" + pack("<i", 0x64ee178 - plt - 6)
    jumps = [(kind, sym[0], add) for va, kind, sym, add in node.relas(".rela.plt")
             if va == 0x64ee178]
    assert jumps == [(7, "_Unwind_Resume", 0)]
    assert node.read(0x1680caf, 7) == b"\x48\x8d\x3d" + pack("<i", 0x46e9bd - 0x1680cb6)
    assert node.read(0x46e9bd, 36) == b"panic in a destructor during cleanup"
    print("Calls 0x2c5a3e8, 0x55d0918, 0x55d2a78 via 0x64e7da8 and result tests verified")
    print("Deallocator and panic GOT slots, _Unwind_Resume PLT and jump slot verified")


def verify_model_evidence(node):
    # RIP-relative LEAs in the two validators point at the messages
    # and placeholder format used by the behavior fixtures.
    for site, opcode, va, literal in [
        (0x448e404, "4c8d25", 0x7d2610, b"template already registered"),
        (0x448e5e6, "4c8d25", 0x7d262b, b"limit exceeded"),
        (0x44931a0, "488d05", 0x7d27f6, b"unused template keyword"),
        (0x449307f, "4c8d25", 0x449f16, b"\x01{\xc0\x01}\0"),
    ]:
        assert node.read(site, 7) == bytes.fromhex(opcode) + pack("<i", va - site - 7)
        assert node.read(va, len(literal)) == literal
    assert node.read(0x448e5d8, 7) == bytes.fromhex("4881f9") + pack("<I", 10_000)
    print("ID and keyword validator references, 10000 limit and placeholder format verified")


# RELA offset -> (type, symbol or role, node VA). No operand is derived
# from the target window during placement.
SITES = {
    0x036: (PLT32, "check_ids", 0x448e3b0),
    0x07d: (PLT32, "validate", 0x4492f10),
    0x10a: (PLT32, "insert", 0x3ce1b50),
    0x121: (PLT32, "template_drop", 0x44e3b70),
    0x16d: (PLT32, "template_drop", 0x44e3b70),
    0x181: (GOTPCREL, "_rjem_sdallocx", 0x64df4a0),
    0x1c2: (PLT32, "tree", 0x35bee20),
    0x23d: (PC32, "side", 0x7d266f),
    0x259: (PLT32, "search", 0x455c510),
    0x290: (PC32, "invalid", 0x7d06af),
    0x2ac: (PLT32, "error_drop", 0x44e0810),
    0x2c2: (PC32, "parent", 0x7d2689),
    0x2da: (PC32, "invalid", 0x7d06af),
    0x345: (PLT32, "template_drop", 0x44e3b70),
    0x359: (GOTPCREL, "_rjem_sdallocx", 0x64df4a0),
    0x361: (PLT32, "_Unwind_Resume", 0x63f0a50),
    0x367: (GOTPCREL, "panic", 0x64df4c0),
}
LITERALS = {
    "invalid": b"invalid template id",
    "side": b"invalid template side name",
    "parent": b"parent template is not a question template",
}
SYMBOL_PARTS = {
    "error_drop": "main..errors..Error$u20$as$u20$core..ops..drop..Drop$GT$4drop",
    "template_drop": "drop_in_place$LT$main..Template$GT$",
    "panic": "4core9panicking16panic_in_cleanup",
}


def verify_symbol(obj, node, sym, role, va):
    name, section, offset, size = sym
    if role in LITERALS:
        literal = LITERALS[role]
        assert obj.names[section].startswith(".rodata")
        assert (size or len(obj.section(section))) == len(literal)
        assert obj.section(section)[offset:offset+len(literal)] == literal == node.read(va, len(literal))
    elif role in SYMBOL_PARTS:
        assert SYMBOL_PARTS[role] in name, (role, name)
    else:
        assert name == role, (role, name)


def place(obj, node):
    raw = obj.section(".text.register")
    assert len(raw) == SIZE
    symbols = obj.names.index(".symtab")
    definitions = [obj.symbol(symbols, i) for i in range(len(obj.section(symbols)) // 24)]
    assert [s[1:] for s in definitions if s[0] == "register"] == [
        (obj.names.index(".text.register"), 0, SIZE)]
    relas = list(obj.relas(".rela.text.register"))
    assert [r[0] for r in relas] == list(SITES)
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        expected, role, va = SITES[field]
        assert kind == expected and addend == -4
        assert raw[field:field+4] == bytes(4)
        opcode = {PLT32: b"\xe8", PC32: b"\x48\x8d\x05", GOTPCREL: b"\xff\x15"}[kind]
        assert raw[field-len(opcode):field] == opcode
        verify_symbol(obj, node, sym, role, va)
        # S (or PLT entry / GOT slot) + A - P. Never read a displacement
        # from the reference function to compute the candidate.
        pack_into("<i", placed, field, va + addend - (START + field))
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    assert raw_diff == 60 and sha256(raw).hexdigest() == (
        "6e36bc9871fec835ae14abf7e2b1b27fad7d0a4a133450abc8be7eadadc5b55b")
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA placements verified, including three messages")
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
    obj, = (o for o in objects if ".text.register" in o.names)
    verify_frames(node, obj)
    verify_dynamic(node)
    verify_model_evidence(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    compare(placed, reference)
    assert sha256(placed).hexdigest() == WINDOW
    print(f"Placed and target SHA-256 {WINDOW}")
    print(f"0/{SIZE} differing bytes")
    for field, label in [(0x35, "call opcode"), (0x181, "GOT displacement")]:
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
