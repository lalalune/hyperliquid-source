"""Check the unwind record, length dispatch, byte comparisons and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x27415d0, 655
TABLE, SLOTS, MIN_LEN = 0x5f49ac, 13, 1
TABLE2, SLOTS2, BASE_CHAR = 0x5f49e0, 20, 0x62
TOTAL_SLOTS = SLOTS + SLOTS2
BY_CHAR = {98: 144, 101: 520, 110: 556, 111: 63, 112: 185, 114: 91, 117: 230}
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "fd4f171c9ffe83dae53ad22fd434e86ff0a263eda52cc50da5c5817f5e214f5b"
WINDOW = "306bf260a6f23045afb77c8e945aae6f6c3ee46949a4ef3427a1899d89736125"
JUMPS = "a3b94f931ef87ab7604dc0ee36cc4491cea83444a4e8bbf80754e47019901120"

MISS = 0x1ff
BY_LENGTH = {1: 32, 2: 100, 3: 239, 4: 419, 7: 492, 8: 72, 12: 153, 13: 194}
ACCEPTED = [(1, 'o', 2), (1, 'e', 6), (1, 'r', 9), (1, 'p', 10), (1, 'n', 11), (1, 'b', 12), (1, 'u', 21), (2, 'dp', 0), (2, 'du', 1), (2, 'os', 3), (2, 'bl', 12), (3, 'pmv', 7), (3, 'pma', 8), (3, 'enp', 11), (3, 'bog', 13), (3, 'pml', 15), (3, 'bwo', 19), (3, 'mbs', 20), (4, 'pmmt', 4), (4, 'pmmu', 5), (4, 'pmdl', 14), (4, 'uobc', 16), (4, 'ubgl', 17), (4, 'ubul', 18), (7, 'enabled', 6), (8, 'reserves', 9), (12, 'usdt_usdc_px', 10), (13, 'user_to_state', 21)]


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
        self.sections = list(iter_unpack("<IIQQQQIIQQ", self.data[offset:offset + size * count]))
        table = self.section(names)
        self.names = [string(table, s[0]) for s in self.sections]

    def section(self, index):
        if isinstance(index, str):
            index = self.names.index(index)
        offset, size = self.sections[index][4:6]
        result = self.data[offset:offset + size]
        assert len(result) == size
        return result

    def base(self, name):
        return self.sections[self.names.index(name)][3]

    def read(self, name, va, size):
        _, kind, flags, base, offset, length, *_ = self.sections[self.names.index(name)]
        assert flags & 2 and kind != 8 and base <= va and va + size <= base + length
        start = offset + va - base
        return self.data[start:start + size]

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


def pc32(buf, base, rela, offset, symbol, address, addend):
    """Validate one R_X86_64_PC32 against the expected section symbol and place S+A-P."""
    field, kind, target, adjustment = rela
    assert (field, kind, target, adjustment) == (offset, 2, symbol, addend)
    assert buf[field:field + 4] == bytes(4)
    pack_into("<i", buf, field, address + adjustment - (base + field))


def verify_frames(node, obj, symbols, text_symbol):
    header = node.section(".eh_frame_hdr")
    base = node.base(".eh_frame_hdr")
    eh = node.base(".eh_frame")
    assert header[:4] == bytes.fromhex("011b033b")
    delta, count = unpack_from("<iI", header, 4)
    assert base + 4 + delta == eh and len(header) == 12 + 8 * count
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == count and list(frames) == sorted(frames)
    fde = frames[START]
    assert fde == eh + 0xaa7a4
    assert unpack_from("<ii", header, 0x389bc) == (START - base, fde - base)

    linked = node.read(".eh_frame", fde, 20)
    length, distance, pc_delta, extent, aug = unpack_from("<IIiIB", linked)
    assert length == 16 and fde + 4 - distance == eh
    assert (fde + 8 + pc_delta, extent, aug) == (START, SIZE, 0)
    assert linked[17:] == bytes(3)
    cie = node.read(".eh_frame", eh, 24)
    assert unpack_from("<II", cie) == (20, 0)
    assert cie[8:17] == b"\x01zR\0\x01\x78\x10\x01\x1b"

    assert not any(name.startswith(".gcc_except_table") for name in obj.names)
    local = bytearray(obj.section(".eh_frame"))
    assert len(local) == 48 and local[:24] == cie
    assert unpack_from("<II", local, 24) == (20, 28)
    rela, = obj.relas(".rela.eh_frame", symbols)
    pc32(local, fde - 24, rela, 0x20, text_symbol, START, 0)
    assert local[32:44] == linked[8:]
    assert local[44:] == bytes(4)
    print(f"FDE .eh_frame+{fde - eh:#x} [{START:#x}, {START + extent:#x}), {extent} bytes")
    print("Matching zR CIE and FDE instructions, four extra zero padding bytes in object")
    print("No LSDA or .gcc_except_table in target codegen unit")


def place(node, obj, reference):
    assert len(set(obj.names)) == len(obj.names)
    assert sorted(name for name, s in zip(obj.names, obj.sections) if s[1] in (4, 9)) == [
        ".rela.eh_frame", ".rela" + RODATA, ".rela" + TEXT]
    symbols = list(obj.symbols())
    text = obj.names.index(TEXT)
    rodata = obj.names.index(RODATA)
    assert obj.sections[text][1:3] == (1, 6)
    assert obj.sections[rodata][1:3] == (1, 2)
    assert [s for s in symbols if s[0] == "target_fn"] == [("target_fn", 0x12, text, 0, SIZE)]
    text_symbol = (TEXT, 3, text, 0, 0)
    table_symbol = (RODATA, 3, rodata, 0, 0)
    verify_frames(node, obj, symbols, text_symbol)

    raw = obj.section(TEXT)
    assert len(raw) == SIZE and sha256(raw).hexdigest() == RAW
    diffs = [i for i, (a, b) in enumerate(zip(raw, reference, strict=True)) if a != b]
    assert diffs == list(range(0x13, 0x17)) + list(range(0x32, 0x36))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    lea1, lea2 = obj.relas(".rela" + TEXT, symbols)
    assert raw[0x10:0x13] == reference[0x10:0x13] == b'H\x8d\r'
    assert START + 0x17 + unpack_from("<i", reference, 0x13)[0] == TABLE
    pc32(code, START, lea1, 0x13, table_symbol, TABLE, -4)
    assert raw[0x2f:0x32] == reference[0x2f:0x32] == b'H\x8d\x15'
    assert START + 0x36 + unpack_from("<i", reference, 0x32)[0] == TABLE2
    pc32(code, START, lea2, 0x32, table_symbol, TABLE, 4 * SLOTS - 4)

    table = bytearray(obj.section(RODATA))
    assert table == bytes(4 * TOTAL_SLOTS)
    relas = list(obj.relas(".rela" + RODATA, symbols))
    assert len(relas) == TOTAL_SLOTS
    for index in range(SLOTS):
        offset = 4 * index
        target = BY_LENGTH.get(index + MIN_LEN, MISS)
        pc32(table, TABLE, relas[index], offset, text_symbol, START, target + offset)
    for index in range(SLOTS2):
        sec_offset = 4 * (SLOTS + index)
        sub_offset = 4 * index
        target = BY_CHAR.get(BASE_CHAR + index, MISS)
        pc32(table, TABLE, relas[SLOTS + index], sec_offset, text_symbol, START, target + sub_offset)
    print(f"Placed 2 text, {TOTAL_SLOTS} jump table ({SLOTS}+{SLOTS2}) and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(table)


def verify_dispatch(code, table):
    assert code[:10] == bytes.fromhex("4889f8 48ffca 4883fa0c")
    assert code[10:12] == b"\x0f\x87"
    assert 16 + unpack_from("<i", code, 12)[0] == MISS
    assert code[0x10:0x13] == b'H\x8d\r'
    assert START + 0x17 + unpack_from("<i", code, 0x13)[0] == TABLE
    assert code[0x17:0x20] == bytes.fromhex("48631491 4801ca ffe2")
    assert len(table) == 4 * TOTAL_SLOTS
    for length, (delta,) in enumerate(iter_unpack("<i", table[:4 * SLOTS]), MIN_LEN):
        assert TABLE + delta == START + BY_LENGTH.get(length, MISS)
    assert code[0x20:0x29] == bytes.fromhex("0fb60e 83c19e 83f913")
    assert code[0x29:0x2b] == b"\x0f\x87"
    assert 0x2f + unpack_from("<i", code, 0x2b)[0] == MISS
    assert code[0x2f:0x32] == b'H\x8d\x15'
    assert START + 0x36 + unpack_from("<i", code, 0x32)[0] == TABLE2
    assert code[0x36:0x3f] == bytes.fromhex("48630c8a 4801d1 ffe1")
    for offset_idx, (delta,) in enumerate(iter_unpack("<i", table[4 * SLOTS:])):
        assert TABLE2 + delta == START + BY_CHAR.get(BASE_CHAR + offset_idx, MISS)
    assert code[MISS:0x208] == bytes.fromhex("b116 884801 c60000 c3")


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    jumps = node.read(".rodata", TABLE, 4 * TOTAL_SLOTS)
    assert sha256(reference).hexdigest() == WINDOW and sha256(jumps).hexdigest() == JUMPS
    path, = sys.argv[2:]
    placed, table = place(node, Elf(path, 1), reference)
    require_match(placed, reference)
    require_match(table, jumps)
    verify_dispatch(reference, jumps)
    verify_dispatch(placed, table)
    print(f"Verified {TOTAL_SLOTS} destinations ({SLOTS} at {TABLE:#x} + {SLOTS2} at {TABLE2:#x}) with 0/{len(table)} differing jump table bytes")
    print(f"Jump table SHA-256 {sha256(table).hexdigest()}")
    for length, name, code in ACCEPTED:
        print(f"Length {length:2} -> {name} -> (0, {code})")
    print(f"All {len(ACCEPTED)} accepted field/alias names verified, default +{MISS:#x} -> (0, 22)")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(74, 'reserves literal'), (19, 'PC32 displacement')]:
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
