"""Place twelve helpers from disjoint #115 callers, ELF symbols and data."""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-005-i3912-trailing-json"
sys.path.insert(0, str(PRIOR))
from witness import c, NODE, SHA, START, PRETTY, PACK, REFERENCES

# Roles are identified by the parent writer and its traced dependency graph.
# Keep the selection independent of any operands inside the twelve helpers.
SPECS = {
    "panic": (0x1680E60, 18, 1),
    "add": (0x1681DA0, 25, 2),
    "sub": (0x1681E40, 25, 2),
    "grow": (0x43BD550, 233, 4),
    "reserve": (0x43BD910, 142, 3),
    "variant": (0x4598B80, 977, 17),
    "escape": (0x46708B0, 552, 10),
    "digits": (0x46EF430, 321, 7),
    "key": (0x4713BA0, 520, 10),
    "end": (0x4719120, 330, 6),
    "tagged": (0x471BA50, 784, 20),
    "syntax": (0x5C54800, 121, 5),
}
ROLES = {
    "tagged": "serialize_struct", "key": "serialize_key",
    "digits": "digits", "end": "SerializeStruct$GT$3end",
    "variant": "variant", "escape": "format_escaped_str_contents",
    "reserve": "do_reserve_and_handle", "syntax": "syntax",
    "add": "panic_const_add_overflow", "sub": "panic_const_sub_overflow",
    "panic": "panic",
}
XREFS = {r: REFERENCES[k] for r, k in ROLES.items() if r != "variant"}
XREFS.update({
    "variant": (START, 0x360), "grow": (PACK, 0x2EB),
    "memcpy": (PRETTY, 0x15A), "unreachable": (PRETTY, 0x1FF),
    "map_location": (PRETTY, 0x206), "end_location": (PRETTY, 0x2D2),
    "open_location": (0x46D1DD0, 0x1246),
    "key_location": (0x4661D50, 0xCE), "tag_location": (0x471B870, 0xE1),
    "digits_location": (0x4670E90, 0x1B9), "pairs": (0x46EF580, 0xE5),
    "escape_table": (0x4778320, 0x11), "hex_digits": (0x4778320, 0x18),
    "raw_suffix": (0x46F5570, 0x757), "raw_prefix": (0x46F5570, 0x75F),
    "reserve_error": (0x46DBA10, 0x146),
    "rallocx": (0x231DC90, 0x6D), "realloc": (0x231DC90, 0x7B),
    "mallocx": (0x43BD780, 0x9B), "malloc": (0x43BD780, 0xE6),
    "alloc_error": (0x46D0470, 0x115A), "cleanup": (0x46D4DF0, 0x27B),
    "drop_error": (0x5C548A0, 0x7), "resume": (0x5C548A0, 0x39),
    "panic_fmt": (0x1681D60, 0x13),
})
LOCATIONS = {
    "key_location": ("serde_json", "src/ser.rs", 641, 42),
    "map_location": ("serde_json", "src/ser.rs", 664, 42),
    "open_location": ("serde_json", "src/ser.rs", 2022, 9),
    "end_location": ("serde_json", "src/ser.rs", 2032, 9),
    "tag_location": ("serde", "src/private/ser.rs", 293, 67),
    "digits_location": ("itoa", "src/lib.rs", 215, 1),
}
GOT = {"panic", "add", "sub", "syntax", "reserve_error", "rallocx", "realloc",
       "mallocx", "malloc", "alloc_error", "cleanup", "panic_fmt"}
TABLES = {"escape_table", "hex_digits"}
ESCAPES = bytearray(256)
ESCAPES[:32] = b"u" * 32
for code, rep in zip((8, 9, 10, 12, 13, 34, 92), b'btnfr"\\', strict=True):
    ESCAPES[code] = rep
LITERALS = {
    "unreachable": b"internal error: entered unreachable code",
    "pairs": "".join(f"{n:02d}" for n in range(100)).encode(),
    "raw_prefix": b"$serde_json::pri", "raw_suffix": b"rivate::RawValue",
    "add_message": b"attempt to add with overflow",
    "sub_message": b"attempt to subtract with overflow",
    "hex_digits": b"0123456789abcdef", "escape_table": bytes(ESCAPES),
}


class Withheld(c.Image):
    """Only allow code and data reads disjoint from all twelve measured intervals."""

    def __init__(self):
        super().__init__(NODE, SHA)
        for va, size, _ in SPECS.values():
            assert self.frames.pop(va)["end"] == va + size

    def read(self, va, n):
        if any(va < start + length and va + n > start
               for start, length, _ in SPECS.values()):
            raise ValueError("held-out helper")
        return super().read(va, n)


def location(image, va):
    n, line, col = struct.unpack("<QII", image.read(va + 8, 16))
    assert 0 < n < 4096
    path = image.read(image.relative[va], n)
    role, = [role for role, (crate, suffix, x, y) in LOCATIONS.items()
             if (line, col) == (x, y) and path.endswith(("/" + suffix).encode())
             and path.rsplit(("/" + suffix).encode(), 1)[0].split(b"/")[-1]
             .split(b"-")[0] == crate.encode()]
    return role, dict(line=line, column=col, path_length=n, path_sha256=c.digest(path))


def symbol_binding(image, va, name):
    """Validate the PLT jump and slot, or the directly addressed GOT slot."""
    if name == "memcpy":
        c.memcopy(image, va)
        return dict(symbol="memcpy", glob_dat=hex(va))
    slot = c.pc(image.read(va, 6), va, 2)
    assert image.read(va, 2) == b"\xff\x25"
    table = image.elf.get_section_by_name(".rela.plt")
    entry, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
    symbol = image.elf.get_section(table["sh_link"]).get_symbol(entry["r_info_sym"]).name
    assert name == "resume" and symbol == "_Unwind_Resume"
    assert entry["r_info_type"] == 7 and not entry["r_addend"]
    return dict(symbol=symbol, plt=hex(va), jump_slot=hex(slot))


def predict(image):
    assert all(va not in image.frames for va, _, _ in SPECS.values())
    code, refs, dest = {}, {}, {}
    for role, (base, offset) in XREFS.items():
        if base not in code:
            body = image.body(base)
            code[base] = (body, {i.address: i for i in c.decode(body)})
        body, instructions = code[base]
        insn = instructions[offset]
        k, = c.references([insn])
        dest[role] = c.pc(body, base, k)
        refs[role] = dict(base=hex(base), site=hex(base + offset),
                          bytes=insn.bytes.hex(), body_sha256=c.digest(body))
    ro = image.elf.get_section_by_name(".rodata")
    data = image.read(ro["sh_addr"], ro["sh_size"])
    for role in ("add_message", "sub_message"):
        literal = LITERALS[role]
        assert data.count(literal) == 1
        dest[role] = ro["sh_addr"] + data.index(literal)
    assert len(dest) == len(set(dest.values()))
    binding = {}
    for role, va in dest.items():
        value = image.relative[va] if role in GOT | TABLES else va
        record = dict(destination=hex(va), resolved=hex(value))
        if role in SPECS:
            assert value == SPECS[role][0]
        elif role in LITERALS:
            literal = LITERALS[role]
            assert image.read(value, len(literal)) == literal
            record.update(data_hex=literal.hex())
        elif role in LOCATIONS:
            label, info = location(image, value)
            assert label == role
            record.update(info)
        elif role in ("memcpy", "resume"):
            record.update(symbol_binding(image, va, role))
        else:
            other = image.body(value)
            record.update(external_helper_length=len(other), sha256=c.digest(other))
        binding[role] = record
    return dest, dict(xrefs=refs, bindings=binding)


def exception_frame(image, va):
    """Decode the zPLR CIE, PC-relative FDE and LSDA for Error::syntax."""
    frame = image.frames[va]
    cie, fde, lsda = (frame[k] for k in ("cie", "fde", "lsda"))
    header = image.read(cie, 32)
    entry = image.read(fde, 40)
    assert header[:19] == bytes.fromhex("1c00000000000000017a504c5200017810079b")
    assert header[23:25] == b"\x1b\x1b"  # PC-relative signed 32-bit LSDA and initial PC
    assert int.from_bytes(entry[:4], "little") == 36 and entry[16] == 4
    assert fde + 4 - int.from_bytes(entry[4:8], "little") == cie
    assert fde + 8 + struct.unpack_from("<i", entry, 8)[0] == va
    assert int.from_bytes(entry[12:16], "little") == frame["end"] - va
    assert fde + 17 + struct.unpack_from("<i", entry, 17)[0] == lsda
    slot = cie + 19 + struct.unpack_from("<i", header, 19)[0]
    personality = image.relative[slot]
    assert len(image.body(personality)) == 1439
    end = min(item["lsda"] for item in image.frames.values()
              if item["lsda"] is not None and item["lsda"] > lsda)
    assert end - lsda == 24
    table = image.read(lsda, end - lsda)
    # No LPStart, PC-relative indirect type, byte-sized ULEBs in this table.
    assert table[:5] == bytes.fromhex("ff9b11010c") and max(table[5:17]) < 128
    boundaries = {i.address for i in c.decode(image.body(va))} | {frame["end"] - va}
    sites = []
    for k in range(5, 17, 4):
        start, length, pad, action = table[k:k+4]
        assert {start, start + length, pad} <= boundaries
        sites.append([start, length, pad, action])
    return dict(cie=header.hex(), fde=entry.hex(), personality_slot=hex(slot),
                personality=hex(personality), lsda=table.hex(), call_sites=sites)


def exception_program(record):
    """Exclude only the CIE reference, initial PC, personality slot and LSDA pointer."""
    h, f = bytes.fromhex(record["cie"]), bytes.fromhex(record["fde"])
    return h[:19] + h[23:], f[:4] + f[12:17] + f[21:], record["lsda"], record["call_sites"]


if __name__ == "__main__":
    addresses, evidence = predict(Withheld())
    print("Disjoint witness destinations", len(addresses), "xrefs", len(evidence["xrefs"]))
