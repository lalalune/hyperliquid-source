"""Check the unwind record, length dispatch, byte comparisons and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2741860, 1762
TABLE, SLOTS, MIN_LEN = 0x5f4a30, 17, 13
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "87db6329bc4aed04dc507e4f70b7f00d83873695eb47a7220bc45cb37679f52d"
WINDOW = "8f5522895a681b0b14954453d3b84c55d6f8043469138683a426261e2942a7e7"
JUMPS = "6b5d9f47503ce5f5fc2d04e364e8d30f35b3991c1961ab1087d5335bf2b678b4"

LEN13_DISPATCH, HL_TAIL = 0x021, 0x5fb
LEN19_DISPATCH, BINANCE_TAIL = 0x453, 0x66b
MISS, STORE = 0x6d9, 0x6db

# In instruction order. The table is indexed by length, independently of code order.
# Lengths 13 and 19 each dispatch on byte 0 before comparing bytes 1..len.
CASES = [
    (0x021, b"default_clamp", 2, "je_store_jmp_miss"),
    (0x0b5, b"perp_to_funding_multiplier", 6, "je_store_jmp_miss"),
    (0x1bf, b"asset_to_premiums", 0, "inline_zero"),
    (0x271, b"perp_to_funding_interest_rate", 7, "je_store_jmp_miss"),
    (0x399, b"default_impact_usd", 3, "je_store_jmp_miss"),
    (0x453, b"override_impact_usd", 1, "jne_miss_jmp_store"),
    (0x523, b"perp_to_funding_clamp", 8, "je_store_jmp_miss"),
    (0x5fb, b"hl_only_perps", 4, "je_store_jmp_miss"),
    (0x66b, b"use_binance_formula", 5, "je_store_fallthrough_miss"),
]
BY_LENGTH = {
    13: LEN13_DISPATCH,
    17: 0x1bf,
    18: 0x399,
    19: LEN19_DISPATCH,
    21: 0x523,
    26: 0x0b5,
    29: 0x271,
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


def pc32(buf, base, rela, offset, symbol, address, addend):
    """Validate one R_X86_64_PC32 against the expected section symbol and place S+A-P."""
    field, kind, target, adjustment = rela
    assert (field, kind, target, adjustment) == (offset, 2, symbol, addend)
    assert buf[field:field+4] == bytes(4)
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
    assert fde == eh + 0xaa7b8
    assert unpack_from("<ii", header, 0x389c4) == (START - base, fde - base)

    linked = node.read(".eh_frame", fde, 20)
    length, distance, pc_delta, extent, aug = unpack_from("<IIiIB", linked)
    assert length == 16 and fde + 4 - distance == eh
    assert (fde + 8 + pc_delta, extent, aug) == (START, SIZE, 0)
    assert linked[17:] == bytes(3)  # DW_CFA_nop only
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
    assert local[44:] == bytes(4)  # terminal object alignment, also DW_CFA_nop
    print(f"FDE .eh_frame+{fde-eh:#x} [{START:#x}, {START+extent:#x}), {extent} bytes")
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
    assert raw[0x11:0x14] == reference[0x11:0x14] == b"\x48\x8d\x0d"
    assert START + 0x18 + unpack_from("<i", reference, 0x14)[0] == TABLE
    pc32(code, START, lea, 0x14, table_symbol, TABLE, -4)

    table = bytearray(obj.section(RODATA))
    assert table == bytes(4 * SLOTS)
    relas = obj.relas(".rela" + RODATA, symbols)
    for index, rela in zip(range(SLOTS), relas, strict=True):
        offset = 4 * index
        target = BY_LENGTH.get(index + MIN_LEN, MISS)
        pc32(table, TABLE, rela, offset, text_symbol, START, target + offset)
    print(f"Placed 1 text, {SLOTS} jump table and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(table)


def branch(code, pc, opcode, target):
    """Check a specific relative jump and its destination, returning the next PC."""
    assert code.startswith(opcode, pc), f"branch opcode at +{pc:#x}"
    field = pc + len(opcode)
    short = opcode in (b"\x74", b"\x75", b"\xeb")
    end = field + (1 if short else 4)
    delta, = unpack_from("<b" if short else "<i", code, field)
    assert end + delta == target, f"branch target at +{pc:#x}"
    return end


def verify_dispatch(code, table):
    # Preserve the output pointer, check unsigned (length - 13) <= 16,
    # then index signed 32-bit offsets relative to the LEA destination.
    assert code[:11] == bytes.fromhex("4889f8 4883c2f3 4883fa10")
    assert branch(code, 11, b"\x0f\x87", MISS) == 0x11
    assert code[0x11:0x14] == b"\x48\x8d\x0d"
    assert START + 0x18 + unpack_from("<i", code, 0x14)[0] == TABLE
    assert code[0x18:0x21] == bytes.fromhex("48631491 4801ca ffe2")
    assert len(table) == 4 * SLOTS and len(BY_LENGTH) == 7
    for length, (delta,) in enumerate(iter_unpack("<i", table), MIN_LEN):
        assert TABLE + delta == START + BY_LENGTH.get(length, MISS), length

    # Every block compares consecutive input bytes. Lengths 13 and 19 each
    # dispatch on byte 0 ('h'/'d' at +0x021; 'u'/'o' at +0x453).
    stores = bytes.fromhex("884801 c60009 c3")  # +1 = CL, +0 = 9, return
    pc = 0x21
    for entry, name, field, ending in CASES:
        assert pc == entry, (hex(pc), hex(entry), name)
        start_index = 0
        if entry == LEN13_DISPATCH:
            assert code[pc:pc+6] == bytes([0x0f, 0xb6, 0x0e, 0x83, 0xf9, ord("h")])
            pc = branch(code, pc + 6, b"\x0f\x84", HL_TAIL)
            assert code[pc:pc+3] == bytes([0x83, 0xf9, ord("d")])
            pc = branch(code, pc + 3, b"\x0f\x85", MISS)
            start_index = 1
        elif entry == LEN19_DISPATCH:
            assert code[pc:pc+6] == bytes([0x0f, 0xb6, 0x0e, 0x83, 0xf9, ord("u")])
            pc = branch(code, pc + 6, b"\x0f\x84", BINANCE_TAIL)
            assert code[pc:pc+3] == bytes([0x83, 0xf9, ord("o")])
            pc = branch(code, pc + 3, b"\x0f\x85", MISS)
            start_index = 1
        elif entry in (HL_TAIL, BINANCE_TAIL):
            start_index = 1
        for index in range(start_index, len(name)):
            byte = name[index]
            last = index == len(name) - 1
            if last and field != 0:
                assert code[pc:pc+2] == bytes([0xb1, field])
                pc += 2
            cmp = b"\x80\x3e" if index == 0 else bytes([0x80, 0x7e, index])
            assert code.startswith(cmp, pc) and code[pc+len(cmp)] == byte, (name, index)
            pc += len(cmp) + 1
            if last and ending in ("je_store_jmp_miss", "je_store_fallthrough_miss"):
                je = b"\x74" if code[pc] == 0x74 else b"\x0f\x84"
                pc = branch(code, pc, je, STORE)
            else:
                jne = b"\x75" if code[pc] == 0x75 else b"\x0f\x85"
                pc = branch(code, pc, jne, MISS)
        if ending == "inline_zero":
            assert code.startswith(b"\x31\xc9" + stores, pc)
            pc += 2 + len(stores)
        elif ending == "je_store_jmp_miss":
            jmp = b"\xeb" if code[pc] == 0xeb else b"\xe9"
            pc = branch(code, pc, jmp, MISS)
        elif ending == "jne_miss_jmp_store":
            pc = branch(code, pc, b"\xe9", STORE)
        elif ending == "je_store_fallthrough_miss":
            assert pc == MISS
        else:
            raise AssertionError(ending)
    assert pc == MISS and code[MISS:STORE] == b"\xb1\x09"
    assert code[STORE:] == stores


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    jumps = node.read(".rodata", TABLE, 4 * SLOTS)
    assert sha256(reference).hexdigest() == WINDOW and sha256(jumps).hexdigest() == JUMPS
    path, = sys.argv[2:]
    placed, table = place(node, Elf(path, 1), reference)
    require_match(placed, reference)
    require_match(table, jumps)
    verify_dispatch(reference, jumps)
    verify_dispatch(placed, table)
    print(f"Verified {SLOTS} destinations at {TABLE:#x} with 0/{len(table)} differing jump table bytes")
    print(f"Jump table SHA-256 {sha256(table).hexdigest()}")
    for offset, name, field, _ in CASES:
        print(f"Length {len(name):2} -> +{offset:#05x} {name.decode()} -> (9, {field})")
    comparisons = sum(len(name) for _, name, _, _ in CASES)
    print(f"All {comparisons} byte comparisons verified, default +{MISS:#x} -> (9, 9)")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x26, "hl_only_perps dispatch byte"), (0x14, "PC32 displacement")]:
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
