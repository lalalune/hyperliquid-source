"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A88380, 705
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "bcefc58ea1c13bb1206e48b94960d6e238bfd00ed0becf3c983fd902f1e705db"
PLT32, GOTPCREL = 4, 9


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
        START: SIZE, 0x2a83ef0: 2718, 0x2aae850: 488, 0x35bf460: 146,
        0x4556410: 308, 0x2a8bc40: 433, 0x369b360: 744,
    }
    for pc, expected in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    eh = node.sections[node.names.index(".eh_frame")][3]
    assert fde == eh + 0xd4394
    length, cie_distance = unpack_from("<II", node.read(fde, 8))
    assert fde + 4 - cie_distance == eh and length == 56
    # The common entry uses zR (no L) and the FDE has zero augmentation bytes.
    cie = node.read(eh, 24)
    assert cie[8:12] == b"\x01zR\0" and node.read(fde + 16, 1) == b"\0"
    assert ".gcc_except_table.target_fn" not in obj.names
    local = obj.section(".eh_frame")
    assert local[:24] == cie
    (site, kind, sym, addend), = obj.relas(".rela.eh_frame")
    assert (site, kind, sym[0], addend) == (32, 2, ".text.target_fn", 0)
    # Compare the complete range, augmentation and CFA instructions.
    # The relocatable file pads the final FDE to eight bytes.
    assert unpack_from("<II", local, 24) == (len(local) - 28, 28)
    assert local[36:] == node.read(fde + 12, length - 8) + bytes(4)
    print(f"FDE [{START:#x}, {START+SIZE:#x}) and six callee ranges verified")
    print("Matching frame instructions, no LSDA or landing pads")
    slots = [(info, dest) for slot, info, dest in iter_unpack("<QQq", node.section(".rela.dyn"))
             if slot == 0x64e7180]
    assert slots == [(8, 0x369b360)]
    print("check_sub GOT 0x64e7180 -> 0x369b360 verified")

    # Evidence for the projections, read only from the mapped callees.
    for va, expected in [
        (0x2a84515, "4d897508"),          # first success payload +8
        (0x2a84523, "6641c74500a201"),    # success tag
        (0x2a8bdcb, "4c896308"),          # second success payload +8
        (0x2a8bdcf, "66c703a201"),        # success tag
        (0x35bf466, "440fb786f2070000"),  # node length
        (0x35bf485, "483b8cfea0070000"),  # keys, index starts at -1
        (0x35bf4cc, "488bb4fef8070000"),  # child edge
        (0x455647c, "4c69d6b8000000"),    # deque stride
        (0x369b37b, "488b9f88000000"),    # substate +0x88
    ]:
        code = bytes.fromhex(expected)
        assert node.read(va, len(code)) == code
    print("Success stores, tree offsets, deque stride and substate access verified")


DROP = ("_ZN4main10destructor63_$LT$impl$u20$core..ops..drop..Drop$u20$for$u20$"
        "main..Error$GT$4drop17hd699ecd5e999831cE")
SITES = {
    0x03d: (PLT32, "step_one", 0x2a83ef0),
    0x0b1: (PLT32, DROP, 0x2aae850),
    0x0ea: (PLT32, "search_tree", 0x35bf460),
    0x10a: (PLT32, "search_rows", 0x4556410),
    0x162: (PLT32, "step_two", 0x2a8bc40),
    0x1d6: (PLT32, DROP, 0x2aae850),
    0x206: (GOTPCREL, "check_sub", 0x64e7180),
    0x23a: (PLT32, "step_two", 0x2a8bc40),
    0x2ae: (PLT32, DROP, 0x2aae850),
}


def place(obj, node):
    raw = obj.section(".text.target_fn")
    assert len(raw) == SIZE
    table = obj.names.index(".symtab")
    definitions = [obj.symbol(table, i) for i in range(len(obj.section(table)) // 24)]
    assert [s[1:] for s in definitions if s[0] == "target_fn"] == [
        (obj.names.index(".text.target_fn"), 0, SIZE)]
    relas = list(obj.relas(".rela.text.target_fn"))
    assert [r[0] for r in relas] == list(SITES)
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        required_kind, name, va = SITES[field]
        assert (kind, sym, addend) == (required_kind, (name, 0, 0, 0), -4)
        opcode = b"\xe8" if kind == PLT32 else b"\xff\x15"
        assert raw[field-len(opcode):field] == opcode
        assert raw[field:field+4] == bytes(4)
        # Independently decode the linked destination, then compute S + A - P.
        pc = START + field
        assert pc + 4 + unpack_from("<i", node.read(pc, 4))[0] == va
        pack_into("<i", placed, field, va + addend - pc)
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed (8 PLT32, 1 GOTPCREL)")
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
    obj, = (o for o in objects if ".text.target_fn" in o.names)
    verify_frames(node, obj)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    require_match(placed, reference)
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0xe9, "call opcode"), (0x206, "GOT displacement")]:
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
