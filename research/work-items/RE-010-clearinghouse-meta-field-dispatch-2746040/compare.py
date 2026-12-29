"""Check the unwind record, relocations, jump table(s), and full target_fn."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2746040, 3235
TABLE, TABLE_SIZE = 0x5f51e8, 156
HDR_OFF, FDE_OFF = 0x38a9c, 0xaaa18
TEXT, RODATA = ".text.target_fn", ".rodata.target_fn"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RAW = "0498c1879f6389877bef4fcc746fdf808eba5fd4ce15db447f6ac4b223b1c789"
WINDOW = "9a6feda6820e506a7dd3e45d3b385b2ee236d0a2920b784fcb6ef9228cd2575a"
JUMPS = "d0dc937aab0b3386281674bac789449c9e3db3f8ab2b4bcbcf3c2de16b9b6d68"

SUBTABLES = [(0, 39, 'len 3..=41')]
TEXT_RELAS = [(20, '.rodata.target_fn', 6246888, -4)]
JT_ADDENDS = [33, 1219, 795, 2349, 3242, 3246, 3250, 3254, 2435, 3262, 883, 1317, 1467, 3278, 2783, 3286, 3290, 2587, 397, 3302, 1059, 625, 157, 3318, 3322, 3326, 3330, 3334, 3338, 3342, 3346, 1699, 3354, 3358, 3362, 3366, 3370, 3374, 2073]
ACCEPTED_NAMES = [('meta', 0), ('user_states', 1), ('oracle', 2), ('total_net_deposit', 3), ('total_non_bridge_deposit', 4), ('perform_auto_deleveraging', 5), ('adl_shortfall_remaining', 6), ('bridge2_withdraw_fee', 7), ('daily_exchange_scaled_and_raw_vlms', 8), ('halted_assets', 9), ('override_max_signed_distances_from_oracle', 10), ('max_withdraw_leverage', 11), ('last_set_global_time', 12), ('lnsgt', 13), ('usdc_ntl_scale', 14), ('isolated_external', 15), ('isolated_oracle', 16), ('moh', 17), ('znfn', 18)]
IGNORE_CODE = 19
TAMPER_CONTROLS = [
    (0x23, "moh literal"),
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
    assert fde == eh + FDE_OFF
    assert unpack_from("<ii", header, HDR_OFF) == (START - base, fde - base)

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
    rela_span = sorted(off + j for off, _, _, _ in TEXT_RELAS for j in range(4))
    assert set(diffs).issubset(set(rela_span))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {len(diffs)}/{SIZE} differing bytes")
    code = bytearray(raw)
    t_relas = list(obj.relas(".rela" + TEXT, symbols))
    assert len(t_relas) == len(TEXT_RELAS)
    for rela, (off, _, sym_va, addend) in zip(t_relas, TEXT_RELAS, strict=True):
        pc32(code, START, rela, off, table_symbol, sym_va, addend)

    table = bytearray(obj.section(RODATA))
    assert len(table) == TABLE_SIZE and table == bytes(TABLE_SIZE)
    relas = list(obj.relas(".rela" + RODATA, symbols))
    assert len(relas) == len(JT_ADDENDS) == TABLE_SIZE // 4
    for index, (rela, addend) in enumerate(zip(relas, JT_ADDENDS, strict=True)):
        pc32(table, TABLE, rela, 4 * index, text_symbol, START, addend)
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
    print(f"Accepted {len(ACCEPTED_NAMES)} field names/aliases -> tag 9, default -> (9, {IGNORE_CODE})")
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
