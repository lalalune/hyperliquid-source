"""Place the reader's ELF64 RELA records and compare the full reader body on node #115."""

import hashlib
import re
import struct
import sys
from pathlib import Path

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x297B000, 1880
READER = re.compile(r"_ZN9user_fees6reader9user_fees17h[0-9a-f]{16}E")
PC32, PLT32, GOTPCREL = 2, 4, 9

# From the target disassembly. Each destination is a symbol VA, PLT entry
# or GOT slot. The two deque specializations have different key/value types.
# Require the object to supply the corresponding site, kind, symbol and addend.
BINDINGS = {
    0x07C: (PLT32, "SpecFromIterNested", 0x237C590),
    0x08B: (PLT32, "IndexMap$LT$K$C$V$C$S$GT$3get", 0x2B6E2B0),
    0x0BF: (GOTPCREL, "FeeTracker14user_fee_state", 0x64E6A50),
    0x127: (GOTPCREL, "FeeTracker$GT$8schedule", 0x64E6DA0),
    0x173: (PLT32, "11search_tree", 0x35BDC20),
    0x1B5: (PLT32, "binary_search_by17hcd508c369db71728E", 0x4559130),
    0x253: (GOTPCREL, "FeeTracker17referral_discount", 0x64E6DA8),
    0x3E6: (PC32, ".Lanon.", 0x459348),
    0x3EB: (PLT32, "binary_search_by17hcecf168e374471d7E", 0x24CD750),
    0x459: (PC32, ".LCPI3_0", 0x451210),
    0x461: (PC32, ".LCPI3_1", 0x450170),
    0x474: (PC32, "reader5POW10", 0x7CAB68),
    0x499: (GOTPCREL, "NaiveDate8add_days", 0x64E0AA0),
    0x6C7: (PC32, ".data.rel.ro..Lanon.", 0x64768D8),
    0x6CD: (GOTPCREL, "option13unwrap_failed", 0x64DF830),
    0x6D6: (PC32, "anon.", 0x465A73),
    0x6DD: (PC32, "anon.", 0x63FC130),
    0x6E8: (GOTPCREL, "option13expect_failed", 0x64DF770),
    0x6FA: (PLT32, "drop_in_place$LT$l1..schedule..Schedule", 0x29EF4C0),
    0x72E: (PLT32, "drop_in_place$LT$l1..schedule..Schedule", 0x29EF4C0),
    0x74C: (GOTPCREL, "_rjem_sdallocx", 0x64DF4A0),
    0x754: (PLT32, "_Unwind_Resume", 0x63F0A50),
}
GOT = {
    0x64E6A50: 0x3C18260, 0x64E6DA0: 0x2ED6590, 0x64E6DA8: 0x3C17390,
    0x64E0AA0: 0x16290D0, 0x64DF830: 0x1680C10, 0x64DF770: 0x1680BD0,
    0x64DF4A0: 0x635DE30,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def string(table, start):
    return table[start:table.index(b"\0", start)].decode()


class Elf:
    """Little-endian x86-64 sections, symbols and explicit-addend relocations."""

    def __init__(self, path, kind):
        self.data = Path(path).read_bytes()
        ident, ty, machine = struct.unpack_from("<6s10xHH", self.data)
        require((ident, ty, machine) == (b"\x7fELF\x02\x01", kind, 62), path)
        offset, stride, count, strings = struct.unpack_from("<Q10xHHH", self.data, 40)
        require(stride == 64, "bad section header size")
        self.headers = [struct.unpack_from("<IIQQQQIIQQ", self.data, offset + i * stride)
                        for i in range(count)]
        table = self.section(strings)
        self.names = [string(table, h[0]) for h in self.headers]

    def section(self, index):
        start, size = self.headers[index][4:6]
        return self.data[start:start + size]

    def at(self, name, va, size):
        header = self.headers[self.names.index(name)]
        addr, offset, length = header[3:6]
        require(addr <= va <= addr + length - size, f"{va:#x} outside {name}")
        start = offset + va - addr
        return self.data[start:start + size]

    def symbols(self):
        index = self.names.index(".symtab")
        names = self.section(self.headers[index][6])
        for pos, info, _, sec, start, size in struct.iter_unpack("<IBBHQQ", self.section(index)):
            name = self.names[sec] if info & 15 == 3 else string(names, pos)
            yield name, info & 15, sec, start, size

    def rela(self, index):
        h = self.headers[index]
        require(h[1] == 4 and h[9] == 24, "expected ELF64 SHT_RELA")
        return struct.iter_unpack("<QQq", self.section(index))


def target(path):
    node = Elf(path, 3)
    digest = hashlib.sha256(node.data).hexdigest()
    require(digest == NODE, "wrong node SHA-256")
    print(f"node #115 sha256 {digest}")
    # .eh_frame+0x4b771c, DW_EH_PE_pcrel | DW_EH_PE_sdata4
    frame = node.names.index(".eh_frame")
    pos = 0x4B771C
    length, cie, delta, size = struct.unpack_from("<IIiI", node.section(frame), pos)
    start = node.headers[frame][3] + pos + 8 + delta
    require((length, pos + 4 - cie, start, size) == (0x50, 0x39672C, START, SIZE),
            "wrong FDE")
    print(f"FDE {start:#x}..{start + size:#x} ({size} bytes)")
    relative = {va: addend for va, info, addend in node.rela(node.names.index(".rela.dyn"))
                if info == 8}
    require(all(relative.get(slot) == dest for slot, dest in GOT.items()), "GOT mismatch")
    # The two panic locations name original source files. Bind their target
    # addresses without claiming our own file names or line numbers match.
    for va, suffix in [(0x64768D8, b"l1/src/spot_meta.rs"), (0x63FC130, b"chrono/src/naive/date/mod.rs")]:
        _, length, line, _ = struct.unpack("<QQII", node.at(".data.rel.ro", va, 24))
        path = node.at(".rodata", relative[va], length)
        require(path.endswith(suffix), f"unexpected panic site {va:#x}")
        print(f"node panic site {va:#x} {suffix.decode()} line {line}")
    return node, node.at(".text", start, size)


def extract(paths, node):
    objects = [Elf(path, 1) for path in paths]
    hits = [(obj, sec, start, size) for obj in objects
            for name, ty, sec, start, size in obj.symbols() if ty == 2 and READER.fullmatch(name)]
    require(len(hits) == 1, f"expected one reader, found {len(hits)}")
    obj, sec, start, size = hits[0]
    raw = obj.section(sec)
    require((start, size, len(raw)) == (0, SIZE, SIZE), "unexpected reader bounds")
    tables = [i for i, h in enumerate(obj.headers) if h[1] in (4, 9) and h[7] == sec]
    require(len(tables) == 1, "expected one relocation table")
    require(obj.names[obj.headers[tables[0]][6]] == ".symtab", "wrong symbol table")
    symbols = list(obj.symbols())
    records = {}
    destinations = {}
    constants = {0x3E6: 8, 0x459: 16, 0x461: 16, 0x474: 2048, 0x6D6: 34}
    for offset, info, addend in obj.rela(tables[0]):
        require(offset in BINDINGS and offset not in records, f"unexpected RELA +{offset:#x}")
        kind, key, va = BINDINGS[offset]
        name, _, section, value, _ = symbols[info >> 32]
        require((info & 0xFFFFFFFF, addend) == (kind, -4) and key in name,
                f"wrong relocation +{offset:#x} {name}")
        require(raw[offset:offset + 4] == bytes(4), f"nonzero RELA field +{offset:#x}")
        if kind == GOTPCREL:
            require(va in GOT, f"unverified GOT slot {va:#x}")
        if offset in constants:
            length = constants[offset]
            owner = obj
            if section == 0:
                # ThinLTO imports the panic message from the model crate.
                (owner, section, value), = [
                    (other, s, v) for other in objects
                    for n, _, s, v, sz in other.symbols() if n == name and s and sz == length
                ]
            actual = owner.section(section)[value:value + length]
            require(actual == node.at(".rodata", va, length), f"constant mismatch at {va:#x}")
        require(destinations.setdefault(name, va) == va, f"inconsistent binding for {name}")
        records[offset] = (va, addend)
    require(records.keys() == BINDINGS.keys(), "missing relocation")
    print(f"{len(records)} RELA records, {len(GOT)} GOT targets, {sum(constants.values())} constant bytes verified")
    return raw, records


def place(raw, records):
    code = bytearray(raw)
    for offset, (destination, addend) in records.items():
        displacement = destination + addend - (START + offset)
        struct.pack_into("<i", code, offset, displacement)
    return bytes(code)


def compare(label, code, expected):
    require(len(code) == len(expected) == SIZE, "length mismatch")
    diffs = [i for i in range(SIZE) if code[i] != expected[i]]
    print(f"{label} {len(diffs)}/{SIZE} differing bytes", *(f"+{i:#x}" for i in diffs[:8]))
    return diffs


def main():
    node, expected = target(sys.argv[1])
    raw, records = extract(sys.argv[2:], node)
    print("raw reader sha256", hashlib.sha256(raw).hexdigest())
    compare("before placement", raw, expected)
    placed = place(raw, records)
    require(not compare("RELA placement", placed, expected), "reader mismatch")
    print("placed sha256", hashlib.sha256(placed).hexdigest())
    bad = bytearray(raw)
    bad[0x7B] ^= 1
    require(compare("opcode control", place(bad, records), expected) == [0x7B],
            "failed to reject changed call opcode")
    wrong = records.copy()
    va, addend = wrong[0x7C]
    wrong[0x7C] = (va + 1, addend)
    require(compare("destination control", place(raw, wrong), expected) == [0x7C],
            "failed to reject changed collector destination")
    print("PASS  exact reader, 2/2 corruptions rejected")


if __name__ == "__main__":
    main()
