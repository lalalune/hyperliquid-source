"""Check the same loop with the allocator from the locked wire-asset build."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

import verify as v
from verify import c

OUTER = [
    (0xA4, 4, "from_iter", 0x3DCAA40, -4),
    (0xBB, 4, "4drop", 0x392FCF0, -4),
    (0xEE, 4, "binary_search_by", 0x4555B00, -4),
    (0x135, 4, "from_iter", 0x388A2D0, -4),
    (0x142, 4, "4drop", 0x392FCF0, -4),
    (0x17E, 4, "4drop", 0x4590EF0, -4),
    (0x19A, 9, "_rjem_sdallocx", 0x64DF4A0, -4),
    (0x2B2, 9, "_rjem_sdallocx", 0x64DF4A0, -4),
    (0x2D5, 4, "_Unwind_Resume", 0x63F0A50, -4),
    (0x2F0, 4, "_Unwind_Resume", 0x63F0A50, -4),
]
ENTRY = [
    (0xCA, 4, "from_iter", 0x3DAB3E0, -4),
    (0x117, 4, "dying_next", 0x3908620, -4),
    (0x15F, 4, "binary_search_by", 0x45547E0, -4),
    (0x1B0, 4, "from_iter", 0x388BC80, -4),
    (0x24D, 9, "_rjem_sdallocx", 0x64DF4A0, -4),
    (0x287, 4, "dying_next", 0x3908620, -4),
    (0x3BA, 4, "_Unwind_Resume", 0x63F0A50, -4),
    (0x3DF, 4, "_Unwind_Resume", 0x63F0A50, -4),
]
TREE = [
    (0x49, 4, "insert_recursing", 0x34CA290, -4),
    (0x6B, 9, "_rjem_malloc", 0x64DF480, -4),
    (0xEA, 9, "handle_alloc_error", 0x64DF490, -4),
    (0xF1, 2, "anon.", 0x4585C0, -4),
    (0xF8, 2, "anon.", 0x6465080, -4),
    (0x103, 9, "5panic", 0x64DF730, -4),
]


def main(directory, write):
    elf = c.ROOT / "artifacts/node/115/hl-node"
    image = elf.read_bytes()
    assert c.sha(image) == c.DIGEST
    fdes = {f["start"]: f for f in c.fde_extents(image)[1] if f["section"] == ".text"}
    sec = [s for s in c.sections(image) if s["address"]]

    def read(a, n):
        s, = [s for s in sec if s["address"] <= a and a+n <= s["address"]+s["size"]]
        off = a - s["address"] + s["offset"]
        return image[off:off+n]

    dyn, = [s for s in sec if s["name"] == ".rela.dyn"]
    ptr = {p: a for p, k, a in struct.iter_unpack("<QQq", read(dyn["address"], dyn["size"])) if k == 8}
    got = {0x64DF4A0: 0x635DE30, 0x64DF480: 0x6355830, 0x64DF490: 0x141E251, 0x64DF730: 0x1680E60}
    assert all(ptr[k] == a for k, a in got.items())
    assert read(ptr[0x6465080], 91).endswith(b"library/alloc/src/collections/btree/node.rs")
    assert struct.unpack("<QII", read(0x6465088, 16)) == (91, 670, 9)
    with elf.open("rb") as stream:
        target = ELFFile(stream)
        stub = read(0x63F0A50, 6)
        assert stub[:2] == b"\xff\x25"
        slot = 0x63F0A56 + c.word(stub, 2)
        jump, = [r for r in target.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        assert jump["r_info_type"] == 7
        assert target.get_section_by_name(".dynsym").get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"

    funcs, data = v.objects(directory)
    root, = [s for s in funcs if "write_existing" in s]
    raw, edges, _, _ = funcs[root]
    assert raw == (v.HERE / "bodies.bin").read_bytes()
    records = []
    for i, fields in [(None, v.FIELDS), (1, OUTER), (3, ENTRY), (4, TREE)]:
        a = v.VA if i is None else v.FIELDS[i][3]
        name = root if i is None else edges[i]["symbol"]
        b, rows, frame, cie = funcs[name]
        f = fdes[a]
        assert f["end"]-a == len(b)
        dest = read(a, len(b))
        placed = c.place(a, b, rows, fields, dest)
        v.check_operands(a, dest, fields)
        stats = c.compare(b, dest, rows)
        assert stats["relocation_qualified"]
        assert all(dst in fdes or dst == 0x63F0A50 for _, k, _, dst, _ in fields if k == 4)
        target_frame = c.frame(image, f["fde"])
        assert c.word(frame, 12) == len(b) and f["fde"]+8+c.word(target_frame, 8) == a
        lsda = b""
        if i in (1, 3):
            assert frame[16] == target_frame[16] == 4 and frame[21:] == target_frame[21:]
            assert f["fde"] + 17 + c.word(target_frame, 17) == f["lsda"]
            tables = []
            for obj in directory.glob("genesis.genesis.*.o"):
                with obj.open("rb") as stream:
                    table = ELFFile(stream).get_section_by_name(".gcc_except_table." + name)
                    if table:
                        tables.append(table.data())
            lsda, = tables
            assert lsda == read(f["lsda"], 40 if i == 1 else 36)
        else:
            assert f["lsda"] is None and frame[12:] == target_frame[12:]
        if i == 4:
            assert data[rows[3]["symbol"]] == read(0x4585C0, 32) == b"assertion failed: idx < CAPACITY"
        records.append(dict(symbol=name, fde=f, source_hex=b.hex(), target_hex=dest.hex(),
                            relocations=rows, placements=fields, placed_sha256=placed, comparison=stats,
                            source_frame=frame.hex(), target_frame=target_frame.hex(), lsda=lsda.hex()))
        print("ThinLTO", hex(a), stats["raw_equal_bytes"], "/", len(b), "raw,", len(rows), "placed")
    gaps = {}
    for i in (0, 2):
        symbol = edges[i]["symbol"]
        a = v.FIELDS[i][3]
        b, rows, _, _ = funcs[symbol]
        assert len(b) != fdes[a]["end"]-a
        gaps[hex(a)] = dict(symbol=symbol, fde=fdes[a], source_hex=b.hex(), relocations=rows,
                            target_hex=read(a, fdes[a]["end"]-a).hex())
        print("ThinLTO", hex(a), len(b), "/", fdes[a]["end"]-a, "extent mismatch")
    path = v.HERE / "thin.json"
    result = dict(target_sha256=c.DIGEST, got=got, records=records, gaps=gaps)
    payload = (json.dumps(result, indent=2)+"\n").encode()
    if write:
        path.write_bytes(payload)
    assert path.read_bytes() == payload
    print(path.name, c.sha(payload))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("checks require Python assertions")
    main(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
