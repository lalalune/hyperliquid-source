"""Recover one unwind index entry, FDE and exception table from adjacent rows."""
import struct

from elf_records import check, i32, only
from place import instructions


def uleb(data, pos):
    value = 0
    for k in range(5):
        part = data[pos]
        pos += 1
        value |= (part & 127) << (7*k)
        if part < 128:
            return value, pos
    raise ValueError("oversized exception-table field")


def call_sites(table, text):
    check(table[:2] == b"\xff\x9b", "LSDA encodings")
    delta, p = uleb(table, 2)
    type_base = p + delta
    check(type_base + 4 == len(table) and table[type_base:] == bytes(4), "type-table bound")
    check(table[p] == 1, "call-site encoding")
    n, p = uleb(table, p + 1)
    end = p + n
    # The sole action has filter -1, next 0 and an empty exception list.
    check(table[end:] == b"\x7f" + bytes(8), "exception filter")
    boundaries = {i.address for i in instructions(text)}
    last = 0
    sites = []
    while p < end:
        start, p = uleb(table, p)
        size, p = uleb(table, p)
        pad, p = uleb(table, p)
        action, p = uleb(table, p)
        check(start >= last and size and start in boundaries and
              start + size in boundaries | {len(text)} and pad in boundaries and action in (0, 1),
              "protected span or landing pad")
        sites.append(dict(start=start, end=start+size, pad=pad, action=action))
        last = start + size
    check(p == end and last == len(text) and sum(s["action"] for s in sites) == 1, "exception sites")
    return sites


def place_unwind(img, row, code, start, personality):
    header = img.index[0x1568d80] + 8
    check(header + 8 == img.index[0x1569720], "sorted header neighbors")
    before, cie, earlier = img.unwind(0x1568b20)
    after, cie2, later = img.unwind(0x1569760)
    check(cie == cie2 and cie < before < after, "shared Rust CIE")
    fr = row["unwind"]
    c = bytearray.fromhex(fr["cie"])
    f = bytearray.fromhex(fr["fde"])
    ls = bytes.fromhex(fr["lsda"])
    check(c[9:14] == b"zPLR\0" and c[18:25] == b"\x9b\0\0\0\0\x1b\x1b", "CIE encoding")
    slot = only(p for p, rel in img.dynamic.items() if rel[:2] == (8, personality))
    struct.pack_into("<i", c, 19, slot - (cie + 19))
    check(img.frame(cie) == c, "CIE or callback personality")
    fde = before + len(img.frame(before))
    addr = earlier
    prev = img.read(earlier, 4)
    check(prev[:2] == b"\xff\x9b", "previous LSDA encoding")
    delta, pos = uleb(prev, 2)
    check(img.read(addr + pos + delta, 4) == bytes(4), "previous filter")
    lsda = addr + ((pos + delta + 4 + 3) & ~3)
    check(lsda + len(ls) == later, "exception records are adjacent")
    # LLD aligns this FDE to 4 bytes. Drop only zero DW_CFA_nop padding
    # following the final DW_CFA_def_cfa_offset 352.
    end = len(f.rstrip(b"\0"))
    check(f[end-3:end] == b"\x0e\xe0\x02", "last CFI instruction")
    used = (end + 3) & ~3
    removed = len(f) - used
    check(removed == 4 and fde + used == after and i32(f, 12) == len(code), "complete FDE")
    del f[used:]
    struct.pack_into("<IIi", f, 0, len(f)-4, fde+4-cie, start-fde-8)
    struct.pack_into("<i", f, 17, lsda-fde-17)
    h = struct.pack("<ii", start-img.table, fde-img.table)
    record = dict(header=header, fde=fde, cie=cie, lsda=lsda, cie_bytes=c.hex(),
                  personality_slot=slot, personality=personality,
                  padding_removed=removed, call_sites=call_sites(ls, code))
    return record, [("header", ".eh_frame_hdr", header, h),
                    ("fde", ".eh_frame", fde, bytes(f)),
                    ("lsda", ".gcc_except_table", lsda, ls)]
