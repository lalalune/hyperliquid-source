"""Check the unwind record, relocations, jump table(s), constants, and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x22e15e0, 1004
TABLE, TABLE_SIZE = 0x5e9aa0, 68
HDR_OFF, FDE_OFF = 0x21b54, 0x53020
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "716fe51158e9cdaa10deed06bfc59f8df893b64ce17716a43ac8195b8f939f92"
WINDOW = "bfb6b980f316669c6f4ba1203c36189384922dcff8085c32c6e29502769ba887"
JUMPS = "5a49ad27374e235929a93b34f5f9a939ffef98b963f4778c9bee8c9ab682ffb6"

SUBTABLES = [(0, 17, 'len 5..=21')]
TEXT_RELAS = [(20, '.rodata.target_fn', 6199968, -4), (94, '.LCPI0_4', 4544416, -4), (263, '.LCPI0_2', 4524128, -4), (271, '.LCPI0_3', 4549360, -4), (492, '.LCPI0_0', 4527616, -4), (500, '.LCPI0_1', 4537168, -4)]
JT_ADDENDS = [33, 620, 569, 545, 137, 324, 674, 759, 873, 941, 840, 130, 953, 957, 535, 965, 314]
CST16_CONSTS = [('.LCPI0_4', 64, 4544416, b'transactionsRoot'), ('.LCPI0_2', 32, 4524128, b'tBeaconBlockRoot'), ('.LCPI0_3', 48, 4549360, b'parentBeaconBloc'), ('.LCPI0_0', 0, 4527616, b'ckAccessListHash'), ('.LCPI0_1', 16, 4537168, b'blockAccessListH')]
ACCEPTED_NAMES = [('parentHash', 0), ('ommersHash', 1), ('sha3Uncles', 1), ('miner', 2), ('beneficiary', 2), ('stateRoot', 3), ('transactionsRoot', 4), ('receiptsRoot', 5), ('logsBloom', 6), ('difficulty', 7), ('number', 8), ('gasLimit', 9), ('gasUsed', 10), ('timestamp', 11), ('extraData', 12), ('mixHash', 13), ('nonce', 14), ('baseFeePerGas', 15), ('withdrawalsRoot', 16), ('blobGasUsed', 17), ('excessBlobGas', 18), ('parentBeaconBlockRoot', 19), ('requestsHash', 20), ('blockAccessListHash', 21), ('slotNumber', 22)]
TAG = 9
IGNORE_CODE = 23
TAMPER_CONTROLS = [
    (0x22, "miner literal"),
    (0x14, "PC32 displacement"),
]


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
    """Validate one R_X86_64_PC32 against the expected symbol and place S+A-P."""
    field, kind, target, adjustment = rela
    assert (field, kind, target, adjustment) == (offset, 2, symbol, addend), (rela, (offset, 2, symbol, addend))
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
    assert fde == eh + FDE_OFF
    assert unpack_from("<ii", header, HDR_OFF) == (START - base, fde - base)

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
    assert local[44:] == bytes(4)
    print(f"FDE .eh_frame+{fde-eh:#x} [{START:#x}, {START+extent:#x}), {extent} bytes")
    print("Matching zR CIE and FDE instructions, four extra zero padding bytes in object")
    print("No LSDA or .gcc_except_table in target codegen unit")


def place(node, obj, reference):
    assert len(set(obj.names)) == len(obj.names)
    assert sorted(name for name, s in zip(obj.names, obj.sections) if s[1] in (4, 9)) == [
        ".rela.eh_frame", ".rela" + RODATA, ".rela" + TEXT]
    symbols = list(obj.symbols())
    by_sym = {s[0]: s for s in symbols}
    text = obj.names.index(TEXT)
    rodata = obj.names.index(RODATA)
    assert obj.sections[text][1:3] == (1, 6)
    assert obj.sections[rodata][1:3] == (1, 2)
    assert [s for s in symbols if s[0] == "target_fn"] == [("target_fn", 0x12, text, 0, SIZE)]
    text_symbol = (TEXT, 3, text, 0, 0)
    table_symbol = (RODATA, 3, rodata, 0, 0)
    verify_frames(node, obj, symbols, text_symbol)

    if CST16_CONSTS:
        cst16_idx = obj.names.index(".rodata.cst16")
        cst16_sec = obj.section(cst16_idx)
        for sym_name, sym_off, node_va, expected_bytes in CST16_CONSTS:
            sym = by_sym[sym_name]
            assert sym[2] == cst16_idx and sym[3] == sym_off
            assert cst16_sec[sym_off:sym_off + 16] == expected_bytes
            assert node.read(".rodata", node_va, 16) == expected_bytes
        print(f"Verified {len(CST16_CONSTS)} 16-byte SIMD .rodata.cst16 constants against node #115")

    raw = obj.section(TEXT)
    assert len(raw) == SIZE and sha256(raw).hexdigest() == RAW
    diffs = [i for i, (a, b) in enumerate(zip(raw, reference, strict=True)) if a != b]
    rela_span = sorted(off + j for off, _, _, _ in TEXT_RELAS for j in range(4))
    assert set(diffs).issubset(set(rela_span))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    t_relas = list(obj.relas(".rela" + TEXT, symbols))
    assert len(t_relas) == len(TEXT_RELAS)
    for rela, (off, sym_name, sym_va, addend) in zip(t_relas, TEXT_RELAS, strict=True):
        expected_sym = table_symbol if sym_name == RODATA else by_sym[sym_name]
        pc32(code, START, rela, off, expected_sym, sym_va, addend)

    table = bytearray(obj.section(RODATA))
    assert len(table) == TABLE_SIZE and table == bytes(TABLE_SIZE)
    relas = list(obj.relas(".rela" + RODATA, symbols))
    assert len(relas) == len(JT_ADDENDS) == TABLE_SIZE // 4
    for index, (rela, addend) in enumerate(zip(relas, JT_ADDENDS, strict=True)):
        offset = 4 * index
        pc32(table, TABLE, rela, offset, text_symbol, START, addend)
    for sub_off, slots, _ in SUBTABLES:
        sub_va = TABLE + sub_off
        for i in range(slots):
            delta, = unpack_from("<i", table, sub_off + 4 * i)
            dest = sub_va + delta
            assert START <= dest < START + SIZE, (sub_off, i, hex(dest))
    print(f"Placed {len(TEXT_RELAS)} text, {len(JT_ADDENDS)} jump table and 1 unwind PC32 fields in memory")
    return bytes(code), bytes(table)


def require_match(candidate, reference):
    mismatches = [i for i, (a, b) in enumerate(zip(candidate, reference, strict=True)) if a != b]
    if mismatches:
        raise ValueError(mismatches)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    reference = node.read(".text", START, SIZE)
    jumps = node.read(".rodata", TABLE, TABLE_SIZE)
    assert sha256(reference).hexdigest() == WINDOW and sha256(jumps).hexdigest() == JUMPS
    path, = sys.argv[2:]
    placed, table = place(node, Elf(path, 1), reference)
    require_match(placed, reference)
    require_match(table, jumps)
    print(f"Verified {len(JT_ADDENDS)} destinations across {len(SUBTABLES)} jump table(s) at {TABLE:#x} with 0/{len(table)} differing jump table bytes")
    print(f"Jump table SHA-256 {sha256(table).hexdigest()}")
    print(f"Accepted {len(ACCEPTED_NAMES)} field names/aliases -> tag {TAG}, default -> ({TAG}, {IGNORE_CODE})")
    digest = sha256(placed).hexdigest()
    assert digest == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {digest}")
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in TAMPER_CONTROLS:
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
