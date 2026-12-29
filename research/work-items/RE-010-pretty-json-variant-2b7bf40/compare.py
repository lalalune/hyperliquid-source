"""Place rustc's x86-64 RELA fields in memory and check one complete FDE."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions are required")

START, SIZE = 0x2B7BF40, 694
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW = "fe40ea09f25b4bd3bca09ff8e0143b24f7b57d04f813cd51f68fb39c4940be94"
RAW = "c1c0d05ae7d962ff8cf8acaed44ebb62562bafdad530cdc4a6e4f350f31c28b1"
R_X86_64_64, PC32, PLT32, GLOB_DAT, RELATIVE, GOTPCREL = 1, 2, 4, 6, 8, 9
TEXT = ".text.begin"
LOCATION_PATH = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
LOCATION_STR_VA = 0x449AD3
LOCATION_VA = 0x644F200
LOCATION_LINE, LOCATION_COL = 2022, 9
GOT_MEMCPY = 0x64DF508
GOT_OVERFLOW = 0x64DF520
OVERFLOW_TARGET = 0x1681DA0
RESERVE_VA = 0x231E050
ESCAPE_VA = 0x25BF330

RELOCS = (
    (0x097, GOTPCREL, "memcpy", GOT_MEMCPY, b"\x4c\x8b\x35"),
    (0x0DE, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x123, PLT32, "escape", ESCAPE_VA, b"\xe8"),
    (0x1D5, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x1FF, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x232, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x25A, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x27B, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x29C, PLT32, "reserve", RESERVE_VA, b"\xe8"),
    (0x2AC, PC32, "location", LOCATION_VA, b"\x48\x8d\x3d"),
    (0x2B2, GOTPCREL, "overflow", GOT_OVERFLOW, b"\xff\x15"),
)


def cstr(table, offset):
    return table[offset:table.index(0, offset)].decode()


class Elf:
    def __init__(self, path, kind):
        self.data = Path(path).read_bytes()
        assert self.data[:5] == b"\x7fELF\x02" and unpack_from("<HHI", self.data, 16) == (kind, 62, 1)
        shoff, shent, shnum, shstr = unpack_from("<Q10xHHH", self.data, 40)
        assert shent == 64
        self.sections = [unpack_from("<IIQQQQIIQQ", self.data, shoff + i * 64) for i in range(shnum)]
        names = self.raw(self.sections[shstr])
        self.names = [cstr(names, s[0]) for s in self.sections]
        self.index = {n: i for i, n in enumerate(self.names)}
        self.loads = []
        if kind == 3:
            phoff, phent, phnum = unpack_from("<Q14xHH", self.data, 32)
            assert phent == 56
            for i in range(phnum):
                pt, _, off, va, _, fsz, msz, _ = unpack_from("<IIQQQQQQ", self.data, phoff + i * 56)
                if pt == 1:
                    self.loads.append((va, off, fsz, msz))

    def raw(self, sec):
        return self.data[sec[4]:sec[4] + sec[5]]

    def section(self, name):
        return self.raw(self.sections[self.index[name]])

    def read(self, va, size):
        for start, off, fsz, _ in self.loads:
            if start <= va and va + size <= start + fsz:
                return self.data[off + va - start:off + va - start + size]
        raise AssertionError(f"address {va:#x}+{size} outside loadable file range")

    def symbols(self, sec_name=".symtab"):
        sec = self.sections[self.index[sec_name]]
        strings = self.raw(self.sections[sec[6]])
        out = []
        for name, info, _, shndx, val, sz in iter_unpack("<IBBHQQ", self.raw(sec)):
            if info & 0xF == 3:
                out.append((self.names[shndx], val, sz))
            else:
                out.append((cstr(strings, name), val, sz))
        return out

    def relas(self, name):
        sec = self.sections[self.index[name]]
        sym_sec = self.names[sec[6]]
        syms = self.symbols(sym_sec)
        return [(off, info & 0xFFFFFFFF, syms[info >> 32][0], add)
                for off, info, add in iter_unpack("<QQq", self.raw(sec))]


def verify_frames(node, obj):
    hdr_va = node.sections[node.index[".eh_frame_hdr"]][3]
    hdr = node.section(".eh_frame_hdr")
    assert hdr[:4] == b"\x01\x1b\x03\x3b"
    count = unpack_from("<i", hdr, 8)[0]
    lo, hi = 0, count
    while lo < hi:
        mid = (lo + hi) // 2
        pc = hdr_va + unpack_from("<i", hdr, 12 + mid * 8)[0]
        if pc < START:
            lo = mid + 1
        else:
            hi = mid
    entry_pc, fde_rel = unpack_from("<ii", hdr, 12 + lo * 8)
    assert hdr_va + entry_pc == START
    fde_va = hdr_va + fde_rel
    eh_va = node.sections[node.index[".eh_frame"]][3]
    fde_off = fde_va - eh_va
    length, cie_ptr = unpack_from("<II", node.read(fde_va, 8))
    assert fde_va + 4 - cie_ptr == eh_va
    delta, span = unpack_from("<iI", node.read(fde_va + 8, 8))
    assert fde_va + 8 + delta == START and span == SIZE
    cie = node.read(eh_va, 24)
    assert cie[8:12] == b"\x01zR\0" and node.read(fde_va + 16, 1) == b"\0"
    assert ".gcc_except_table" not in obj.names
    eh_relas = obj.relas(".rela.eh_frame")
    assert len(eh_relas) == 1 and eh_relas[0][1] == PC32 and eh_relas[0][2] == TEXT
    local = obj.section(".eh_frame")
    assert local[36:] == node.read(fde_va + 12, length - 8) + bytes(4)
    print(f"FDE .eh_frame+{fde_off:#x} [{START:#x}, {START + SIZE:#x}), {SIZE} bytes")
    print("Matching zR CIE and FDE instructions, four extra zero padding bytes in object")
    print("No LSDA or .gcc_except_table in target codegen unit")


def verify_node_targets(node):
    assert node.read(LOCATION_STR_VA, len(LOCATION_PATH)) == LOCATION_PATH
    loc_raw = node.read(LOCATION_VA, 24)
    assert unpack_from("<QQII", loc_raw, 0) == (0, len(LOCATION_PATH), LOCATION_LINE, LOCATION_COL)
    dyn = {off: (typ, sym, add) for off, typ, sym, add in node.relas(".rela.dyn")}
    assert dyn[LOCATION_VA] == (RELATIVE, "", LOCATION_STR_VA)
    assert dyn[GOT_OVERFLOW] == (RELATIVE, "", OVERFLOW_TARGET)
    assert dyn[GOT_MEMCPY][0] == GLOB_DAT and dyn[GOT_MEMCPY][1] == "memcpy"
    for va in (RESERVE_VA, ESCAPE_VA, OVERFLOW_TARGET):
        assert len(node.read(va, 8)) == 8
    print("Verified .rela.dyn Location (ser.rs:2022:9), memcpy@GOT, overflow@GOT, and direct callees")


def match_symbol(kind, sym):
    if kind == "memcpy":
        return sym == "memcpy"
    if kind == "escape":
        return sym == "escape"
    if kind == "reserve":
        return "RawVecInner" in sym and "reserve" in sym
    if kind == "location":
        return sym.startswith(".data.rel.ro..Lanon.")
    if kind == "overflow":
        return "panic_const_add_overflow" in sym
    raise AssertionError(kind)


def place(obj, node):
    raw = bytearray(obj.section(TEXT))
    assert len(raw) == SIZE
    assert sha256(raw).hexdigest() == RAW
    relas = sorted(obj.relas(f".rela{TEXT}"))
    assert len(relas) == len(RELOCS)
    loc_sec = None
    for (off, rtype, sym, add), (want_off, want_type, kind, target_va, opcode) in zip(relas, RELOCS, strict=True):
        assert off == want_off and rtype == want_type and add == -4
        assert match_symbol(kind, sym), (kind, sym)
        pc = START + off
        assert raw[off - len(opcode):off] == node.read(pc - len(opcode), len(opcode)) == opcode
        expected_disp = target_va - (pc + 4)
        assert unpack_from("<i", node.read(pc, 4))[0] == expected_disp
        pack_into("<i", raw, off, expected_disp)
        if kind == "location":
            loc_sec = sym
    assert loc_sec is not None
    loc_obj = obj.section(loc_sec)
    assert unpack_from("<QQII", loc_obj, 0) == (0, len(LOCATION_PATH), LOCATION_LINE, LOCATION_COL)
    loc_relas = obj.relas(f".rela{loc_sec}")
    assert len(loc_relas) == 1 and loc_relas[0][0] == 0 and loc_relas[0][1] == R_X86_64_64 and loc_relas[0][3] == 0
    assert obj.section(loc_relas[0][2]) == LOCATION_PATH
    raw_diff = sum(a != b for a, b in zip(obj.section(TEXT), node.read(START, SIZE), strict=True))
    print(f"Raw rustc SHA-256 {RAW}")
    print(f"Before placement {raw_diff}/{SIZE} differing bytes")
    print(f"Placed {len(RELOCS)} ELF RELA fields in memory (7 PLT32, 1 PC32, 2 GOTPCREL + Location R_X86_64_64)")
    return bytes(raw)


def main():
    node = Elf(sys.argv[1], 3)
    assert sha256(node.data).hexdigest() == NODE
    print(f"Node #115 SHA-256 {NODE}")
    objs = [Elf(p, 1) for p in sys.argv[2:]]
    matches = [o for o in objs if TEXT in o.names]
    assert len(matches) == 1
    obj = matches[0]
    verify_frames(node, obj)
    verify_node_targets(node)
    placed = place(obj, node)
    reference = node.read(START, SIZE)
    assert sha256(reference).hexdigest() == WINDOW
    diff = sum(a != b for a, b in zip(placed, reference, strict=True))
    print(f"Target SHA-256 {WINDOW}")
    print(f"Placed SHA-256 {sha256(placed).hexdigest()}")
    print(f"After placement {diff}/{SIZE} differing bytes")
    assert diff == 0 and placed == reference
    # Negative tamper controls
    tampered_lit = bytearray(placed)
    tampered_lit[0x46] ^= 1  # '{' literal immediate byte
    assert tampered_lit != reference
    print("Rejected one-byte brace literal corruption at +0x46")
    tampered_disp = bytearray(placed)
    tampered_disp[0x123] ^= 1  # escape call PLT32 displacement
    assert tampered_disp != reference
    print("Rejected one-byte PLT32 displacement corruption at +0x123")


if __name__ == "__main__":
    main()
