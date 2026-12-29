"""Check the unwind record, dual jump tables, byte comparisons and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2b98b30, 750
LEN_TABLE, LEN_SLOTS, MIN_LEN = 0x607864, 22, 1
CHAR_TABLE, CHAR_SLOTS, MIN_CHAR = 0x6078bc, 45, ord("M")
CHAR_OFFSET = 4 * LEN_SLOTS
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "c3336bd6710c162b0af7c6a8188a6998680bd62baaa51f36e4922b19332e586a"
WINDOW = "eb113e9a8146855869d9dc46854b39b97ed0c6bba4740aaeee37d027d9d53ab9"
LEN_JUMPS = "efae26c23fb6698d30e414769343f69e432393ecf0df9ac32ba880db18e56a6a"
CHAR_JUMPS = "ce8a1c1269afef1d07c08a6cf162591597bdeaf5f1c2742270c9a99932fc94ba"

CHAR_DISPATCH = 0x020
STORE, MISS = 0x215, 0x2a6

# Multi-byte cases in instruction order.
MULTI_CASES = [
    (0x048, b"yearly_rate_curve", 7, "je_store_jmp_miss"),
    (0x0f8, b"pc", 3, "jne_miss_jmp_store"),
    (0x112, b"last_index_update_time", 0, "inline_zero"),
    (0x1f6, b"ltv", 9, "fallthrough_store"),
    (0x21c, b"oracle_px", 8, "je_store_jmp_miss"),
    (0x259, b"leg_to_state", 6, "je_store_fallthrough_miss"),
]

# Single-byte char-table targets (offset in .text.target_fn, byte, field code).
CHAR_CASES = [
    (0x03f, b"M", 4),
    (0x1ed, b"T", 0),
    (0x2af, b"o", 8),
    (0x2b8, b"P", 2),
    (0x2c1, b"t", 1),
    (0x2ca, b"v", 9),
    (0x2d3, b"l", 6),
    (0x2dc, b"m", 5),
    (0x2e5, b"y", 7),
]

# Tail inline returns starting at MISS (+0x2a6) in instruction order.
TAIL_RETURNS = [
    (0x2a6, 10),  # Ignore / default
    (0x2af, 8),   # 'o'
    (0x2b8, 2),   # 'P'
    (0x2c1, 1),   # 't'
    (0x2ca, 9),   # 'v'
    (0x2d3, 6),   # 'l'
    (0x2dc, 5),   # 'm'
    (0x2e5, 7),   # 'y'
]

BY_LENGTH = {1: CHAR_DISPATCH} | {len(name): offset for offset, name, _, _ in MULTI_CASES}
BY_CHAR = {name[0]: offset for offset, name, _ in CHAR_CASES}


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
    assert fde == eh + 0xdb4dc
    assert unpack_from("<ii", header, 0x4960c) == (START - base, fde - base)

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
    assert diffs == list(range(0x13, 0x17)) + list(range(0x32, 0x36))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    lea_len, lea_char = obj.relas(".rela" + TEXT, symbols)
    assert raw[0x10:0x13] == reference[0x10:0x13] == b"\x48\x8d\x0d"
    assert START + 0x17 + unpack_from("<i", reference, 0x13)[0] == LEN_TABLE
    pc32(code, START, lea_len, 0x13, table_symbol, LEN_TABLE, -4)
    assert raw[0x2f:0x32] == reference[0x2f:0x32] == b"\x48\x8d\x15"
    assert START + 0x36 + unpack_from("<i", reference, 0x32)[0] == CHAR_TABLE
    pc32(code, START, lea_char, 0x32, table_symbol, LEN_TABLE, CHAR_OFFSET - 4)

    ro = bytearray(obj.section(RODATA))
    total_slots = LEN_SLOTS + CHAR_SLOTS
    assert ro == bytes(4 * total_slots)
    relas = list(obj.relas(".rela" + RODATA, symbols))
    assert len(relas) == total_slots
    for index in range(LEN_SLOTS):
        offset = 4 * index
        target = BY_LENGTH.get(index + MIN_LEN, MISS)
        pc32(ro, LEN_TABLE, relas[index], offset, text_symbol, START, target + offset)
    for index in range(CHAR_SLOTS):
        slot_offset = 4 * index
        section_offset = CHAR_OFFSET + slot_offset
        target = BY_CHAR.get(index + MIN_CHAR, MISS)
        pc32(ro, LEN_TABLE, relas[LEN_SLOTS + index], section_offset,
             text_symbol, START, target + slot_offset)
    print(f"Placed 2 text, {LEN_SLOTS}+{CHAR_SLOTS} jump table and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(ro[:CHAR_OFFSET]), bytes(ro[CHAR_OFFSET:])


def branch(code, pc, opcode, target):
    """Check a specific relative jump and its destination, returning the next PC."""
    assert code.startswith(opcode, pc), f"branch opcode at +{pc:#x}"
    field = pc + len(opcode)
    short = opcode in (b"\x74", b"\x75", b"\xeb")
    end = field + (1 if short else 4)
    delta, = unpack_from("<b" if short else "<i", code, field)
    assert end + delta == target, f"branch target at +{pc:#x}"
    return end


def verify_dispatch(code, len_table, char_table):
    stores = bytes.fromhex("884801 c60009 c3")  # +1 = CL, +0 = 9, return

    # Length dispatch: unsigned (length - 1) <= 21 -> 22-entry jump table at 0x607864.
    assert code[:10] == bytes.fromhex("4889f8 48ffca 4883fa15")
    assert branch(code, 10, b"\x0f\x87", MISS) == 0x10
    assert code[0x10:0x13] == b"\x48\x8d\x0d"
    assert START + 0x17 + unpack_from("<i", code, 0x13)[0] == LEN_TABLE
    assert code[0x17:0x20] == bytes.fromhex("48631491 4801ca ffe2")
    assert len(len_table) == 4 * LEN_SLOTS and len(BY_LENGTH) == 7
    for length, (delta,) in enumerate(iter_unpack("<i", len_table), MIN_LEN):
        assert LEN_TABLE + delta == START + BY_LENGTH.get(length, MISS), length

    # Length-1 byte dispatch: unsigned (byte - 'M') <= 44 -> 45-entry jump table at 0x6078bc.
    assert code[0x20:0x29] == bytes.fromhex("0fb60e 83c1b3 83f92c")
    assert branch(code, 0x29, b"\x0f\x87", MISS) == 0x2f
    assert code[0x2f:0x32] == b"\x48\x8d\x15"
    assert START + 0x36 + unpack_from("<i", code, 0x32)[0] == CHAR_TABLE
    assert code[0x36:0x3f] == bytes.fromhex("48630c8a 4801d1 ffe1")
    assert len(char_table) == 4 * CHAR_SLOTS and len(BY_CHAR) == 9
    for byte, (delta,) in enumerate(iter_unpack("<i", char_table), MIN_CHAR):
        assert CHAR_TABLE + delta == START + BY_CHAR.get(byte, MISS), chr(byte)

    # Inline return for 'M' (code 4) immediately after the char jump.
    assert code[0x3f:0x48] == b"\xb1\x04" + stores

    # Multi-byte field comparison blocks in instruction order.
    pc = 0x48
    for entry, name, field, ending in MULTI_CASES:
        assert pc == entry, (hex(pc), hex(entry), name)
        for index, byte in enumerate(name):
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
            assert pc == 0x1ed  # shared with char-table 'T'
            assert code.startswith(b"\x31\xc9" + stores, pc)
            pc += 2 + len(stores)
        elif ending == "je_store_jmp_miss":
            jmp = b"\xeb" if code[pc] == 0xeb else b"\xe9"
            pc = branch(code, pc, jmp, MISS)
        elif ending == "jne_miss_jmp_store":
            pc = branch(code, pc, b"\xe9", STORE)
        elif ending == "fallthrough_store":
            assert pc == STORE and code.startswith(stores, pc)
            pc += len(stores)
        elif ending == "je_store_fallthrough_miss":
            assert pc == MISS
        else:
            raise AssertionError(ending)

    # Default (+0x2a6) and remaining 1-byte inline returns (+0x2af..+0x2ee).
    for offset, code_val in TAIL_RETURNS:
        assert pc == offset
        assert code.startswith(bytes([0xb1, code_val]) + stores, pc)
        pc += 2 + len(stores)
    assert pc == SIZE


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    len_jumps = node.read(".rodata", LEN_TABLE, 4 * LEN_SLOTS)
    char_jumps = node.read(".rodata", CHAR_TABLE, 4 * CHAR_SLOTS)
    assert sha256(reference).hexdigest() == WINDOW
    assert sha256(len_jumps).hexdigest() == LEN_JUMPS
    assert sha256(char_jumps).hexdigest() == CHAR_JUMPS
    path, = sys.argv[2:]
    placed, placed_len, placed_char = place(node, Elf(path, 1), reference)
    require_match(placed, reference)
    require_match(placed_len, len_jumps)
    require_match(placed_char, char_jumps)
    verify_dispatch(reference, len_jumps, char_jumps)
    verify_dispatch(placed, placed_len, placed_char)
    print(f"Verified {LEN_SLOTS} length slots at {LEN_TABLE:#x} with 0/{len(placed_len)} differing bytes")
    print(f"Length jump table SHA-256 {sha256(placed_len).hexdigest()}")
    print(f"Verified {CHAR_SLOTS} char slots at {CHAR_TABLE:#x} with 0/{len(placed_char)} differing bytes")
    print(f"Char jump table SHA-256 {sha256(placed_char).hexdigest()}")
    for offset, name, field in CHAR_CASES:
        print(f"Length  1 -> +{offset:#05x} {name.decode()} -> (9, {field})")
    for offset, name, field, _ in MULTI_CASES:
        print(f"Length {len(name):2} -> +{offset:#05x} {name.decode()} -> (9, {field})")
    comparisons = sum(len(name) for _, name, _, _ in MULTI_CASES)
    print(f"All {comparisons} multi-byte comparisons and {len(CHAR_CASES)} char-table cases verified, default +{MISS:#x} -> (9, 10)")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x4a, "yearly_rate_curve literal"), (0x13, "length-table PC32 displacement")]:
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
