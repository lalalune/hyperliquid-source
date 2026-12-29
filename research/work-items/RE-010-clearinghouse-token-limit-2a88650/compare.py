"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2A88650, 971
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "e6614a78f17c3f0e518beeb5f0dca9a6a594a3d350b346d55bf1ea668f839bc2"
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
        START: SIZE, 0x2a88a20: 202, 0x44e0810: 842, 0x4716cc0: 205,
        0x45584b0: 289, 0x2aae850: 488, 0x6355830: 194, 0x141e264: 21,
        0x1680cab: 20, 0x1680c30: 82, 0x5c87d50: 540, 0x4524e40: 369,
        0x447c3b0: 610, 0x46ef6d0: 58, 0x2a5dd20: 293,
    }
    for pc, expected in sizes.items():
        field = frames[pc] + 8
        delta, length = unpack_from("<iI", node.read(field, 8))
        assert (field + delta, length) == (pc, expected)
    fde = frames[START]
    assert fde == node.sections[node.names.index(".eh_frame")][3] + 0x4c8808
    aug_size, delta = unpack_from("<Bi", node.read(fde + 16, 5))
    lsda = fde + 17 + delta
    assert aug_size == 4 and lsda == 0x25570c
    print(f"FDE [{START:#x}, {START+SIZE:#x}), tail caller, 11 callees and 2 formatters verified")
    table = node.read(lsda, 40)
    assert table[:5] == bytes.fromhex("ff9b21011b")
    assert table[32:] == bytes.fromhex("7f00000000000000")
    fields, value, shift = [], 0, 0
    for byte in table[5:32]:
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
        else:
            fields.append(value)
            value = shift = 0
    assert not shift and fields == [
        0, 0x354, 0, 0, 0x354, 0x25, 0x3b0, 0, 0x379, 0x3a, 0, 0,
        0x3b3, 10, 0x3c5, 1, 0x3bd, 14, 0, 0,
    ]
    assert obj.section(".gcc_except_table.resolve") == table
    print("LSDA 0x25570c matches rustc, cleanup +0x3b0 and terminate +0x3c5")


def verify_dynamic(node):
    dynamic = list(iter_unpack("<QQq", node.section(".rela.dyn")))
    relative = {va: add for va, info, add in dynamic if info == 8}
    assert START not in relative.values()
    for slot, dest in [
        (0x64e7178, 0x447c3b0), (0x64df480, 0x6355830), (0x64df498, 0x141e264),
        (0x64e4ea8, 0x4524e40), (0x64df9f0, 0x5c87d50), (0x64df6a0, 0x1680c30),
        (0x64df4c0, 0x1680cab), (0x648c5f8, 0x44e0810), (0x648c610, 0x46ef6d0),
        (0x64474a0, 0x2a5dd20), (0x6476b38, 0x3ced300), (0x6476b40, 0x3c4c590),
    ]:
        assert relative[slot] == dest
    for site, opcode, dest in [(0x2a88aa1, b"\xe9", START), (0x63f0a50, b"\xff\x25", 0x64ee178)]:
        assert node.read(site, len(opcode)+4) == opcode + pack("<i", dest-site-len(opcode)-4)
    assert node.read(0x2a88a60, 5) == bytes.fromhex("4b8b542c58")
    assert node.read(0x2a88a70, 2) == bytes.fromhex("31c9")
    assert node.read(0x2a88a84, 5) == bytes.fromhex("b901000000")
    assert node.read(0x2a88a91, 3) == bytes.fromhex("4989d8")
    assert [(k, s[0], a) for va, k, s, a in node.relas(".rela.plt")
            if va == 0x64ee178] == [(7, "_Unwind_Resume", 0)]
    for desc, addr, path, line, column in [
        (0x648b990, 0x434c18, b"l1/src/dex_registry/clearinghouses.rs", 11, 29),
        (0x6446ee0, 0x435910, b"l1/src/qtys/mod.rs", 847, 1),
        (0x6487478, 0x43f393, b"l1/src/qtys/impl_wei.rs", 6, 1),
        (0x6446ef8, 0x43df4b, b"l1/src/qtys/impl_ntl.rs", 70, 1),
        (0x6476b48, 0x44e31f, b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"
         b"library/std/src/sync/once.rs", 219, 20),
    ]:
        assert relative[desc] == addr and node.read(addr, len(path)) == path
        assert node.read(desc, 24) == pack("<QQII", 0, len(path), line, column)
    print("Tail jump 0x2a88aa1, seven GOT slots, panic data and _Unwind_Resume PLT verified")


# Field offsets are relative to resolve. Only these signed RELA fields are placed.
SITES = {
    0x047: (PLT32, "drop", 0x44e0810),
    0x09f: (PLT32, "drop", 0x44e0810),
    0x0bb: (PLT32, "drop", 0x44e0810),
    0x0d7: (GOTPCREL, "available", 0x64e7178),
    0x108: (PLT32, "account", 0x4716cc0),
    0x10e: (PC32, "state", 0x64fd958),
    0x120: (PC32, "empty", 0x64fd958),
    0x1ce: (GOTPCREL, "allocate", 0x64df480),
    0x21a: (PLT32, "discard_failure", 0x2aae850),
    0x22e: (PLT32, "search", 0x45584b0),
    0x28b: (PC32, "location", 0x6487478),
    0x293: (GOTPCREL, "report", 0x64e4ea8),
    0x2d9: (PC32, "empty", 0x64fd958),
    0x2ef: (PC32, "state", 0x64fd958),
    0x2f6: (PC32, "once_vtable", 0x6476b20),
    0x2fd: (PC32, "once_location", 0x6476b48),
    0x310: (GOTPCREL, "once", 0x64df9f0),
    0x335: (PC32, "location", 0x6446ef8),
    0x341: (GOTPCREL, "report", 0x64e4ea8),
    0x357: (PC32, "message", 0x7d3212),
    0x35e: (PC32, "error", 0x648c5f8),
    0x365: (PC32, "location", 0x648b990),
    0x375: (GOTPCREL, "unwrap_failed", 0x64df6a0),
    0x37e: (PC32, "message", 0x605542),
    0x385: (PC32, "integer", 0x6447488),
    0x38c: (PC32, "location", 0x6446ee0),
    0x39c: (GOTPCREL, "unwrap_failed", 0x64df6a0),
    0x3ac: (GOTPCREL, "allocation_failed", 0x64df498),
    0x3b9: (PLT32, "drop", 0x44e0810),
    0x3c1: (PLT32, "_Unwind_Resume", 0x63f0a50),
    0x3c7: (GOTPCREL, "panic_in_cleanup", 0x64df4c0),
}


def verify_symbol(obj, node, sym, role, va):
    name, section, offset, size = sym
    assert offset == 0
    if role == "message":
        assert obj.section(section) == node.read(va, 43) == b"called `Result::unwrap()` on an `Err` value"
    elif role in ("error", "integer"):
        layout = (112, 16) if role == "error" else (0, 1)
        assert obj.section(section) == node.read(va, 32) == pack("<QQQQ", 0, *layout, 0)
        parts = [(p, s[0]) for p, k, s, a in obj.relas(".rela" + name) if k == 1 and a == 0]
        if role == "error":
            assert parts[0][0] == 0 and "drop_in_place" in parts[0][1]
            assert "main..Error" in parts[1][1]
        else:
            assert "TryFromIntError" in parts[0][1]
        assert parts[-1][0] == 24 and "Debug" in parts[-1][1]
    elif role == "once":
        assert "once5futex" in name and name.endswith("Once4call")
    elif role == "once_vtable":
        assert obj.section(section) == node.read(va, 40) == pack("<5Q", 0, 8, 8, 0, 0)
        entries = list(obj.relas(".rela" + name))
        assert [(p, k, a) for p, k, _, a in entries] == [(24, 1, 0), (32, 1, 0)]
        assert "call_once" in entries[0][2][0] and "call_once_force" in entries[1][2][0]
    elif role in ("state", "empty"):
        assert "main5EMPTY" in name and len(obj.section(section)) == 88
        assert obj.section(section)[80:84] == node.read(va + 80, 4) == pack("<I", 3)
    elif role in ("location", "once_location"):
        # Source coordinates belong to the independent reconstruction.
        p, length, line, col = unpack_from("<QQII", obj.section(section))
        (field, kind, filename, addend), = obj.relas(".rela" + name)
        assert (field, kind, p) == (0, 1, 0) and addend >= 0
        path = obj.section(filename[1])[addend:].split(b"\0", 1)[0]
        assert length == len(path) and line and col
        if role == "once_location":
            assert path.endswith(b"/library/std/src/sync/once.rs")
            assert obj.section(section) == node.read(va, 24)
        else:
            assert path.endswith(b"main.rs")
    elif role == "drop":
        assert "main..Error" in name and "4drop" in name
    elif role in ("unwrap_failed", "panic_in_cleanup"):
        assert name.endswith(role)
    else:
        assert name == role, (role, name)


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
        # The LazyLock state is at EMPTY + 80. Keep the emitted addend.
        assert kind == required_kind and addend == (76 if role == "state" else -4)
        assert node.read(START + field, 4) == pack("<i", va + addend - (START + field))
        assert raw[field:field+4] == bytes(4)
        verify_symbol(obj, node, sym, role, va)
        # S (or PLT entry / GOT slot) + A - P. Never read a displacement
        # from the reference function to compute the candidate.
        pack_into("<i", placed, field, va + addend - (START + field))
    raw_diff = sum(a != b for a, b in zip(raw, node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {sha256(raw).hexdigest()}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"{len(relas)} RELA fields placed, including two LazyLock state references")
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
    for field, label in [(0x46, "call opcode"), (0xd7, "GOT displacement")]:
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
