"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A82220, 914
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "7e3c0fe5a30e8311ebe21551b701b6b79833ce2fb1cc57d9841345519a2e7fc6"
RAW = "ade53516442180b9c1672c233eb6001dac64127304b95514d1576f4c388d67d1"
ABS64, PC32, PLT32, GOTPCREL = 1, 2, 4, 9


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
        assert self.names[header[7]] == section[5:]
        assert self.names[header[6]] == ".symtab"
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, self.symbol(header[6], info >> 32), addend


TEXT = ".text.target_fn"
LOCAL = ".data._ZN4main6target5LOCAL17h190b267f9d2a5546E"
GLOBAL = ".data._ZN4main6target6GLOBAL17hac1ad7662cbca07aE"
ONCE = "_RNvMs0_NtNtNtNtCsjrHSEGnQ3l9_3std3sys4sync4once5futexNtB5_4Once4call"
ANON = "..Lanon.df42598cc6a9e0d7861bff2f29ebf4bf."
RELRO = ".data.rel.ro" + ANON
MASK = ".LCPI6_0"

# Field -> relocation type, ELF symbol, S (or GOT slot), A, opcode and ModR/M.
# The two references to the same once.rs record have distinct linked copies.
SITES = {
    0x053: (PLT32, "lookup", 0x2a8a770, -4, "e8"),
    0x086: (PC32, MASK, 0x453b70, -4, "660f7405"),
    0x0ea: (GOTPCREL, "special", 0x64e5ae8, -4, "ff15"),
    0x16c: (PLT32, "group_row", 0x4716be0, -4, "e8"),
    0x175: (PC32, LOCAL, 0x64fda80, 0x74, "8b05"),
    0x183: (PC32, LOCAL, 0x64fda80, -4, "488d05"),
    0x1c5: (PC32, LOCAL, 0x64fda80, -4, "488d05"),
    0x1db: (PC32, LOCAL, 0x64fda80, 0x74, "488d3d"),
    0x1ec: (PC32, RELRO+"3", 0x648c498, -4, "488d0d"),
    0x1f3: (PC32, RELRO+"2", 0x648c4c0, -4, "4c8d05"),
    0x1f9: (GOTPCREL, ONCE, 0x64df9f0, -4, "ff15"),
    0x20c: (PC32, RELRO+"8", 0x6493948, -4, "488d35"),
    0x212: (GOTPCREL, "report", 0x64e4ea8, -4, "ff15"),
    0x23b: (PC32, RELRO+"8", 0x6493948, -4, "488d35"),
    0x244: (GOTPCREL, "report", 0x64e4ea8, -4, "ff15"),
    0x292: (PLT32, "global_row", 0x4716cc0, -4, "e8"),
    0x298: (PC32, GLOBAL, 0x64fd958, 0x4c, "8b0d"),
    0x2a6: (PC32, GLOBAL, 0x64fd958, -4, "488d0d"),
    0x30f: (PC32, GLOBAL, 0x64fd958, -4, "488d0d"),
    0x325: (PC32, GLOBAL, 0x64fd958, 0x4c, "488d3d"),
    0x32c: (PC32, RELRO+"0", 0x6476b20, -4, "488d0d"),
    0x333: (PC32, RELRO+"2", 0x6476b48, -4, "4c8d05"),
    0x346: (GOTPCREL, ONCE, 0x64df9f0, -4, "ff15"),
    0x355: (PC32, RELRO+"10", 0x6492e68, -4, "488d35"),
    0x35d: (GOTPCREL, "report", 0x64e4ea8, -4, "ff15"),
    0x37b: (PC32, RELRO+"12", 0x6483fe0, -4, "488d35"),
    0x386: (GOTPCREL, "report", 0x64e4ea8, -4, "ff15"),
}


def verify_frames(node, obj):
    base = node.sections[node.names.index(".eh_frame_hdr")][3]
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]
    sizes = {
        START: SIZE, 0x2a8a770: 367, 0x4716be0: 214, 0x4716cc0: 205,
        0x421a520: 347, 0x5c87d50: 540, 0x4524e40: 369,
        # Lazy initializers, then the two vtable methods for each type.
        0x44e9f40: 77, 0x3d25c00: 50, 0x44dd1b0: 138, 0x44db370: 138,
        0x3ced300: 102, 0x3c4c590: 102,
    }
    for pc, size in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, size)
    fde = frames[START]
    eh = node.sections[node.names.index(".eh_frame")][3]
    assert fde == eh + 0xd4270
    assert unpack_from("<II", node.read(fde, 8)) == (76, fde + 4 - eh)
    cie = node.read(eh, 24)
    assert cie[8:12] == b"\x01zR\0" and node.read(fde + 16, 1) == b"\0"
    assert not any(".gcc_except_table" in name for name in obj.names)
    local = obj.section(".eh_frame")
    assert local[:24] == cie
    # The relocation at +0xe0 belongs to this FDE. Compare from the
    # range word through the last CFI byte, including augmentation and padding.
    assert unpack_from("<III", local, 0xd8) == (76, 0xdc, 0)
    assert local[0xe4:] == node.read(fde + 12, 68)
    print(f"FDE [{START:#x}, {START+SIZE:#x}) and 12 related FDEs verified")
    print("Matching zR CIE and FDE instructions, no LSDA or landing pads")


def verify_auxiliary_relas(obj):
    """Pin the other RELA sections in the target codegen unit as well."""
    closure = ".text._ZN3std4sync4once4Once15call_once_force28_$u7b$$u7b$closure$u7d$$u7d$17h"
    shim = ".text._ZN4core3ops8function6FnOnce40call_once$u7b$$u7b$vtable.shim$u7d$$u7d$17h"
    gc, lc = closure+"b62a19c1756d6ce5E", closure+"bfe74fbe08f4e502E"
    gs, ls = shim+"7ca665caeab32109E", shim+"17189e256ce88579E"
    default = "$u20$as$u20$core..default..Default$GT$7default17h"
    ld = ".text._ZN54_$LT$main..Local" + default + "2518796a82832f98E"
    gd = ".text._ZN55_$LT$main..Global" + default + "4e863e7079e7c431E"
    expected = {
        ".eh_frame": [(field, PC32, name, 0) for field, name in [
            (0x20, gc), (0x44, lc), (0x6c, ls), (0x94, gs),
            (0xb8, ld), (0xcc, gd), (0xe0, TEXT)]],
        RELRO+"0": [(24, ABS64, gs, 0), (32, ABS64, gc, 0)],
        RELRO+"3": [(24, ABS64, ls, 0), (32, ABS64, lc, 0)],
        LOCAL: [(0, ABS64, ld, 0)],
        GLOBAL: [(0, ABS64, gd, 0)],
    }
    for suffix in (2, 4, 8, 10, 12):
        name = ".rodata.str1.1" if suffix < 8 else ".rodata" + ANON + str(suffix - 1)
        expected[RELRO+str(suffix)] = [(0, ABS64, name, 0)]
    unwrap = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
    poison = "_RNvNtNtCsjrHSEGnQ3l9_3std4sync9lazy_lock14panic_poisoned"
    for section, field in [(gc, 0x56), (lc, 0x7a), (ls, 0x7a), (gs, 0x56)]:
        expected[section] = [(field, PC32, RELRO+"4", -4),
                             (field+6, GOTPCREL, unwrap, -4),
                             (field+12, GOTPCREL, poison, -4)]
    sections = [s for s, h in zip(obj.names, obj.sections) if h[1] in (4, 9)]
    assert sorted(sections) == sorted(".rela" + s for s in [TEXT, *expected])
    for section, entries in expected.items():
        actual = [(f, k, sym[0], a) for f, k, sym, a in obj.relas(".rela" + section)]
        assert actual == entries, section


def verify_data(node, obj):
    def mapped(section, va, size):
        base, _, extent = node.sections[node.names.index(section)][3:6]
        assert base <= va and va + size <= base + extent
        return node.read(va, size)

    mask = bytes.fromhex("ffffffff") + bytes(12)
    assert obj.section(".rodata.cst16") == mapped(".rodata", 0x453b70, 16) == mask
    slots = {0x64e5ae8: 0x421a520, 0x64df9f0: 0x5c87d50, 0x64e4ea8: 0x4524e40}
    for va in slots:
        assert mapped(".got", va, 8) == bytes(8)
    pointers = dict(slots)
    for section, va, size, init in [
        (LOCAL, 0x64fda80, 128, 0x44e9f40), (GLOBAL, 0x64fd958, 88, 0x3d25c00)
    ]:
        assert obj.section(section) == mapped(".data", va, size)
        assert unpack_from("<I", obj.section(section), size - 8) == (3,)
        pointers[va] = init
    for suffix, va, shim, closure in [
        ("3", 0x648c498, 0x44dd1b0, 0x44db370), ("0", 0x6476b20, 0x3ced300, 0x3c4c590)
    ]:
        assert obj.section(RELRO+suffix) == mapped(".data.rel.ro", va, 40)
        pointers[va+24], pointers[va+32] = shim, closure

    once = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs"
    for suffix, va, path, name, line, column in [
        ("2", 0x648c4c0, 0x44e31f, once, 219, 20),
        ("2", 0x6476b48, 0x44e31f, once, 219, 20),
        ("8", 0x6493948, 0x43df4b, b"l1/src/qtys/impl_ntl.rs", 682, 1),
        ("10", 0x6492e68, 0x436bc9, b"l1/src/scaled_vlm.rs", 16, 21),
        ("12", 0x6483fe0, 0x43e2d0, b"l1/src/raw_vlm.rs", 17, 21),
    ]:
        record = obj.section(RELRO+suffix)
        assert record == mapped(".data.rel.ro", va, 24)
        assert unpack_from("<QQII", record) == (0, len(name), line, column)
        (_, _, sym, _), = obj.relas(".rela" + RELRO + suffix)
        assert obj.section(sym[1])[:len(name)] == mapped(".rodata", path, len(name)) == name
        pointers[va] = path
    # R_X86_64_RELATIVE, no symbol index. Check multiplicity as well as values.
    relas = iter_unpack("<QQq", node.section(".rela.dyn"))
    assert sorted(r for r in relas if r[0] in pointers) == sorted(
        (va, 8, dest) for va, dest in pointers.items())
    print("Verified three GOT slots, mask, LazyLocks, vtables and source locations")


def verify_projections(node):
    # The caller checks tag 0x8000...001b and copies two 16-byte chunks
    # on the alternate path. Confirm the row projections in the callees.
    for va, expected in [
        (0x23e8b0b, "e81097690048b800000000000000804883c01b48398424c00100000f85"),
        (0x23e8c2b, "0f108424c00100000f108c24d00100000f118c24800100000f11842470010000"),
        (0x2a8a77b, "488b9f78090000"),        # record count
        (0x2a8a791, "4c8ba770090000"),        # record array
        (0x2a8a79c, "f3410f6f4c2448"),        # key +0x48
        (0x2a8a850, "488d044048c1e0054c01e04883c008"),  # 96*i + 8
        (0x4716c06, "f3410f6f8c2480000000"),  # group key +0x80
        (0x4716c89, "4869c098000000"),        # group row stride
        (0x4716ce6, "f3410f6f4c2458"),        # global key +0x58
        (0x4716d63, "486bc070"),              # global row stride
        (0x44e9f80, "0f114750"),              # default pair +0x50
        (0x3d25c2d, "0f114740"),              # default pair +0x40
    ]:
        code = bytes.fromhex(expected)
        assert node.read(va, len(code)) == code
    print("Verified caller tag and copy, lookup layouts and default stores")


def place(obj, node):
    raw = obj.section(TEXT)
    assert len(raw) == SIZE and sha256(raw).hexdigest() == RAW
    table = obj.names.index(".symtab")
    symbols = [obj.symbol(table, i) for i in range(len(obj.section(table)) // 24)]
    index, = [i for i, s in enumerate(symbols) if s[0] == "target_fn"]
    assert symbols[index][1:] == (obj.names.index(TEXT), 0, SIZE)
    assert obj.section(table)[index*24 + 4] == 0x12  # GLOBAL FUNC
    relas = list(obj.relas(".rela" + TEXT))
    assert [r[0] for r in relas] == list(SITES)
    interior = {0x175: 0x78, 0x1db: 0x78, 0x298: 0x50, 0x325: 0x50}
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        required, name, va, expected_addend, code = SITES[field]
        section = ".rodata.cst16" if name == MASK else name
        shndx = obj.names.index(section) if required == PC32 else 0
        assert (kind, sym, addend) == (required, (name, shndx, 0, 0), expected_addend)
        opcode = bytes.fromhex(code)
        assert raw[field-len(opcode):field] == opcode
        assert raw[field:field+4] == bytes(4)
        pc = START + field
        # Check the decoded operand independently. Four operands point
        # into the LazyLock, at its state word instead of its base.
        assert node.read(pc - len(opcode), len(opcode)) == opcode
        decoded = pc + 4 + unpack_from("<i", node.read(pc, 4))[0]
        assert decoded == va + interior.get(field, 0)
        pack_into("<i", placed, field, va + addend - pc)
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    assert raw_diff == 106
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed (3 PLT32, 7 GOTPCREL, 17 PC32)")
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
    verify_auxiliary_relas(obj)
    verify_data(node, obj)
    verify_projections(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    require_match(placed, reference)
    assert sha256(placed).hexdigest() == WINDOW
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x52, "call opcode"), (0xea, "GOT displacement")]:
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
