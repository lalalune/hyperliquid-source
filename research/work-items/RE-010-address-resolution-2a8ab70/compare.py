"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A8AB70, 741
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "e52ae1c214bfab7f000a6156f14eca08bcc9f26e5021dd5f78e716dce0a6b519"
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
        assert self.names[header[7]] == section[5:]
        for offset, info, addend in iter_unpack("<QQq", self.section(index)):
            yield offset, info & 0xffffffff, self.symbol(header[6], info >> 32), addend


def verify_frames(node, obj):
    base = node.sections[node.names.index(".eh_frame_hdr")][3]
    header = node.section(".eh_frame_hdr")
    assert header[:4] == bytes.fromhex("011b033b")
    frames = {base + pc: base + fde for pc, fde in iter_unpack("<ii", header[12:])}
    assert len(frames) == unpack_from("<I", header, 8)[0]
    for pc, length in [(START, SIZE), (0x24cd450, 477)]:
        fde = frames[pc]
        delta, count, aug = unpack_from("<iIB", node.read(fde + 8, 9))
        assert (fde + 8 + delta, count, aug) == (pc, length, 0)
    fde = frames[START]
    cie = node.sections[node.names.index(".eh_frame")][3]
    assert fde == cie + 0xd45a8
    assert fde + 4 - unpack_from("<I", node.read(fde + 4, 4))[0] == cie
    assert node.read(cie + 8, 4) == b"\x01zR\0"
    assert ".gcc_except_table.resolve" not in obj.names
    # Compare the range, augmentation and full call-frame instruction stream.
    [(field, kind, _, addend)] = [
        r for r in obj.relas(".rela.eh_frame") if r[2][0] == ".text.resolve"]
    assert (kind, addend) == (PC32, 0)
    eh = obj.section(".eh_frame")
    assert eh[:24] == node.read(cie, 24)
    assert unpack_from("<II", eh, field - 8) == (76, field - 4)
    assert node.read(fde, 4) == pack("<I", 76)
    assert eh[field+4:field+72] == node.read(fde + 12, 68)
    print(f"FDE [{START:#x}, {START+SIZE:#x}), {SIZE} bytes, no LSDA")
    print("rustc CIE and FDE call-frame instructions match")
    print("Deque search FDE [0x24cd450, 0x24cd62d) verified")


def verify_dynamic(node):
    slots = [(info & 0xffffffff, node.symbol(node.names.index(".dynsym"), info >> 32), add)
             for va, info, add in iter_unpack("<QQq", node.section(".rela.dyn"))
             if va == 0x64dfb50]
    assert slots == [(6, ("memcmp", 0, 0, 0), 0)]
    print("memcmp GOT slot 0x64dfb50 verified")


SITES = {
    0x05b: (GOTPCREL, "memcmp", 0x64dfb50),
    0x117: (PLT32, "search", 0x24cd450),
    0x263: (PLT32, "search", 0x24cd450),
}


def place(obj, node):
    raw = obj.section(".text.resolve")
    assert len(raw) == SIZE
    symbols = obj.names.index(".symtab")
    definitions = [obj.symbol(symbols, i) for i in range(len(obj.section(symbols)) // 24)]
    assert [s[1:] for s in definitions if s[0] == "resolve"] == [
        (obj.names.index(".text.resolve"), 0, SIZE)]
    relas = list(obj.relas(".rela.text.resolve"))
    assert [r[0] for r in relas] == list(SITES)
    placed = bytearray(raw)
    for field, kind, sym, addend in relas:
        required_kind, role, va = SITES[field]
        assert kind == required_kind and addend == -4
        assert node.read(START + field, 4) == pack("<i", va + addend - (START + field))
        assert raw[field:field+4] == bytes(4)
        assert sym[0] == role and sym[2] == 0
        # S (or PLT entry / GOT slot) + A - P. Never read a displacement
        # from the reference function to compute the candidate.
        pack_into("<i", placed, field, va + addend - (START + field))
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed")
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
    obj, = (o for o in objects if ".text.resolve" in o.names)
    verify_frames(node, obj)
    verify_dynamic(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    require_match(placed, reference)
    print(f"After placement 0/{SIZE} differing bytes")
    for field, label in [(0x116, "call opcode"), (0x5b, "GOT displacement")]:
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
