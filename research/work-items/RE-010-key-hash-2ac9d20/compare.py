"""Verify two frame records and place the four text relocations for target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2ac9d20, 701
WRITE, WRITE_SIZE = 0x2b41610, 471
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "88e009379752c5124d0067ee238192d78216dd5aafdc6ab133cdd8efc66a116d"
WINDOW = "d93e906ec691ab3f9fde750d6b9eae163311fe9320399dc12888764ed0fbad5d"

TEXT = ".text.target_fn"
WRITER = (".text._RNvXs2_NtNtCsjrHSEGnQ3l9_3std4hash6randomNtB5_13DefaultHasher"
          "NtNtCsgEmfK2I1SDS_4core4hash6Hasher5write")
PC32, PLT32 = 2, 4
# Field offset, relocation type, symbol, addend, linked symbol VA.
SITES = [
    (0x021, PC32, ".LCPI1_0", -4, 0x4522f0),
    (0x034, PC32, ".LCPI1_1", -4, 0x4511c0),
    (0x077, PLT32, WRITER, -4, WRITE),
    (0x13d, PLT32, WRITER, -4, WRITE),
]
CONSTANTS = {
    ".LCPI1_0": (0, bytes.fromhex("75657370656d6f736172656e6567796c")),
    ".LCPI1_1": (16, bytes.fromhex("6d6f646e61726f647365747962646574")),
}


def string(table, offset):
    return table[offset:table.index(b"\0", offset)].decode()


class Elf:
    """Only little-endian x86-64 ELF and the sections used below."""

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

    def base(self, name):
        return self.sections[self.names.index(name)][3]

    def read(self, name, va, size):
        _, kind, flags, base, offset, length, *_ = self.sections[self.names.index(name)]
        assert flags & 2 and kind != 8 and base <= va and va + size <= base + length
        start = offset + va - base
        return self.data[start:start+size]

    def symbols(self):
        table = self.names.index(".symtab")
        header = self.sections[table]
        assert header[1] == 2 and header[9] == 24
        strings = self.section(header[6])
        for name, info, _, section, value, size in iter_unpack("<IBBHQQ", self.section(table)):
            label = self.names[section] if info & 15 == 3 else string(strings, name)
            yield label, info, section, value, size

    def relas(self, name, symbols):
        index = self.names.index(name)
        header = self.sections[index]
        assert header[1] == 4 and header[9] == 24
        assert header[6] == self.names.index(".symtab")
        assert header[7] == self.names.index(name[5:])
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, symbols[info >> 32], addend


def verify_frames(node, obj, symbols):
    base = node.base(".eh_frame_hdr")
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]

    eh = node.base(".eh_frame")
    local = obj.section(".eh_frame")
    assert len(local) == 104
    assert local[:24] == node.read(".eh_frame", eh, 24)
    assert unpack_from("<II", local) == (20, 0) and local[8:12] == b"\x01zR\0"
    assert not any(name.startswith(".gcc_except_table") for name in obj.names)

    # Each PC32 relocation identifies the initial-location field in its FDE.
    records = [
        (0x20, WRITER, WRITE, WRITE_SIZE, 0xd6fc0, 32),
        (0x44, TEXT, START, SIZE, 0xd6a84, 40),
    ]
    relas = list(obj.relas(".rela.eh_frame", symbols))
    for rela, record in zip(relas, records, strict=True):
        field, name, pc, size, offset, length = record
        assert rela == (field, PC32, (name, 3, obj.names.index(name), 0, 0), 0)
        assert unpack_from("<III", local, field-8) == (length, field-4, 0)
        fde = frames[pc]
        assert fde == eh + offset
        linked = node.read(".eh_frame", fde, length+4)
        count, distance, delta, extent, aug = unpack_from("<IIiIB", linked)
        assert count == length and fde + 4 - distance == eh
        assert (fde + 8 + delta, extent, aug) == (pc, size, 0)
        # Range, empty augmentation and the entire instruction stream.
        assert local[field+4:field+length-4] == linked[12:]
        print(f"FDE .eh_frame+{offset:#x} [{pc:#x}, {pc+size:#x}), {size} bytes")
    print("Matching zR CIE and both FDE call-frame programs, no LSDA")


def place(obj, node, reference):
    assert len(set(obj.names)) == len(obj.names)
    assert sorted(name for name, s in zip(obj.names, obj.sections) if s[1] in (4, 9)) == [
        ".rela.eh_frame", ".rela.text.target_fn"]
    symbols = list(obj.symbols())
    for section, info, size in [(TEXT, 0x12, SIZE), (WRITER, 0x02, WRITE_SIZE)]:
        index = obj.names.index(section)
        assert obj.sections[index][1:3] == (1, 6)
        assert len(obj.section(index)) == size
        name = section.removeprefix(".text.")
        assert [s for s in symbols if s[0] == name] == [(name, info, index, 0, size)]
    verify_frames(node, obj, symbols)

    raw = obj.section(TEXT)
    pool = obj.section(".rodata.cst16")
    assert len(pool) == 32
    placed = bytearray(raw)
    relas = list(obj.relas(".rela.text.target_fn", symbols))
    for rela, site in zip(relas, SITES, strict=True):
        field, kind, name, addend, va = site
        if kind == PC32:
            offset, data = CONSTANTS[name]
            sym = (name, 0, obj.names.index(".rodata.cst16"), offset, 0)
            assert pool[offset:offset+16] == data == node.read(".rodata", va, 16)
            opcode = bytes.fromhex("660fef0d")
        else:
            assert kind == PLT32
            sym = (WRITER, 3, obj.names.index(WRITER), 0, 0)
            opcode = b"\xe8"
        assert rela == (field, kind, sym, addend)
        start = field - len(opcode)
        assert raw[start:field] == opcode == reference[start:field]
        assert raw[field:field+4] == bytes(4)
        pc = START + field
        # Decode the linked instruction independently. Only the explicit
        # table supplies S and A for the candidate's signed S + A - P.
        assert pc + 4 + unpack_from("<i", reference, field)[0] == va
        pack_into("<i", placed, field, va + addend - pc)
    print("Both 16-byte XOR constants verified in node and object")
    assert sha256(raw).hexdigest() == RAW
    raw_diff = sum(a != b for a, b in zip(raw, reference, strict=True))
    assert raw_diff == 14
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed (2 PC32, 2 PLT32)")
    return bytes(placed)


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    path, = sys.argv[2:]
    placed = place(Elf(path, 1), node, reference)
    require_match(placed, reference)
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x76, "call opcode"), (0x34, "PC32 displacement")]:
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
