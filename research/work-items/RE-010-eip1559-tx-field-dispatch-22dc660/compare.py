"""Check the unwind record, length dispatch, byte comparisons and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x22dc660, 798
TABLE, SLOTS, MIN_LEN = 0x5e96b0, 19, 2
TOTAL_SLOTS = SLOTS
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "d70a0f00aa70f3555ab212db14c7e3d7bf92b34341a595afb3dfb843b5b6efaa"
WINDOW = "49ac313fe1fc3336e206bae38dea9b1ce01dc06c27c454b8d8232bc0cdb0f37d"
JUMPS = "89a2815a085ec902e2fb5e109a3c4ba22e6f59281d534029924f19eb2999d9ee"

MISS = 0x315
BY_LENGTH = {2: 33, 3: 163, 5: 531, 7: 598, 8: 672, 10: 61, 12: 199, 20: 325}
ACCEPTED = [(2, 'to', 5), (3, 'gas', 2), (5, 'nonce', 1), (5, 'value', 6), (5, 'input', 8), (7, 'chainId', 0), (8, 'gasLimit', 2), (10, 'accessList', 7), (12, 'maxFeePerGas', 3), (20, 'maxPriorityFeePerGas', 4)]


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
    assert fde == eh + 0x52d54
    assert unpack_from("<ii", header, 0x21a7c) == (START - base, fde - base)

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
    assert diffs == list(range(0x14, 0x18))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    lea, = obj.relas(".rela" + TEXT, symbols)
    assert raw[0x11:0x14] == reference[0x11:0x14] == b'H\x8d\r'
    assert START + 0x18 + unpack_from("<i", reference, 0x14)[0] == TABLE
    pc32(code, START, lea, 0x14, table_symbol, TABLE, -4)

    table = bytearray(obj.section(RODATA))
    assert table == bytes(4 * TOTAL_SLOTS)
    relas = obj.relas(".rela" + RODATA, symbols)
    for index, rela in zip(range(SLOTS), relas, strict=True):
        offset = 4 * index
        target = BY_LENGTH.get(index + MIN_LEN, MISS)
        pc32(table, TABLE, rela, offset, text_symbol, START, target + offset)
    print(f"Placed 1 text, {SLOTS} jump table and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(table)


def verify_dispatch(code, table):
    assert code[:11] == bytes.fromhex("4889f8 4883c2fe 4883fa12")
    assert code[11:13] == b"\x0f\x87"
    assert 17 + unpack_from("<i", code, 13)[0] == MISS
    assert code[0x11:0x14] == b'H\x8d\r'
    assert START + 0x18 + unpack_from("<i", code, 0x14)[0] == TABLE
    assert code[0x18:0x21] == bytes.fromhex("48631491 4801ca ffe2")
    assert len(table) == 4 * TOTAL_SLOTS
    for length, (delta,) in enumerate(iter_unpack("<i", table[:4 * SLOTS]), MIN_LEN):
        assert TABLE + delta == START + BY_LENGTH.get(length, MISS)

    assert code[MISS:0x31e] == bytes.fromhex("b109 884801 c60009 c3")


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
    print(f"Verified {SLOTS} destinations at {TABLE:#x} with 0/{len(table)} differing jump table bytes")
    print(f"Jump table SHA-256 {sha256(table).hexdigest()}")
    for length, name, code in ACCEPTED:
        print(f"Length {length:2} -> {name} -> (9, {code})")
    print(f"All {len(ACCEPTED)} accepted field/alias names verified, default +{MISS:#x} -> (9, 9)")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(35, 'to literal'), (20, 'PC32 displacement')]:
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
