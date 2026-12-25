"""RE-006 #3915. Bind both TWAP tracking sites to complete leaf bodies."""
from pathlib import Path
import struct
from roots import a, c, r, PATHS, place

MOVE, COPY, FREE = 0x64df568, 0x64df508, 0x64df4a0
LEFT, RIGHT = 0x4c8e650, 0x4c97c80
DEST = [MOVE, MOVE, COPY, MOVE, COPY, MOVE, COPY, FREE, 0x649a648, 0x913599,
        LEFT, RIGHT, FREE, MOVE, COPY, MOVE, MOVE, COPY, LEFT, RIGHT, 0x913439,
        0x649a540, 0x64df730, 0x9133db, 0x649a510, 0x64df6b8, 0x649a660,
        0x913627, 0x64df730]


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    meta, objs = c.build()
    name, = [k for k in meta if "Ahj14" in k and "3Alt" in k and "remove_leaf_kv" in k]
    elf, raw, refs = c.cursor_object(objs, name)
    rows = []
    for (_, _, tracking, leaf), drop in zip(PATHS, [0x4c2d450, 0x4c2c890], strict=True):
        row = place(t, objs, name, leaf, DEST + [drop, 0x63f0a50, 0x64df4c0])
        row["callers"] = [t.edge(tracking, off, leaf) for off in (0x123, 0x26d)]
        assert t.read(leaf+0xb2d, 3) == bytes.fromhex("c60001")
        rows.append(row)
    slots = {0x649a648:0x4344f8, 0x649a510:0x4344f8, 0x649a540:0x4344f8,
             0x649a660:0x4344f8, 0x64df6b8:0x1680e80, FREE:0x635de30,
             0x64df730:0x1680e60, 0x64df4c0:0x1680cab, COPY:"memcpy", MOVE:"memmove"}
    found = {}
    for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations():
        va = x["r_offset"]
        if va not in slots:
            continue
        if x["r_info_type"] == 8:
            assert not x["r_info_sym"]
            found[va] = x["r_addend"]
        else:
            assert x["r_info_type"] == 6 and not x["r_addend"]
            found[va] = t.elf.get_section_by_name(".dynsym").get_symbol(x["r_info_sym"]).name
    assert slots == found
    data = {}
    for (rel, sym), va in zip(refs, DEST):
        if va in (LEFT, RIGHT):
            direction = "left" if va == LEFT else "right"
            assert "bulk_steal_" + direction in elf.get_section(sym["st_shndx"]).name
        if rel["r_info_type"] != 2:
            continue
        sec = elf.get_section(sym["st_shndx"])
        b = sec.data()
        assert not sym["st_value"] and b
        section = ".data.rel.ro" if va in slots else ".rodata"
        target = t.read(va, len(b), section)
        print(hex(va), b, b == target)
        assert b == target
        data[hex(va)] = b.hex()
        if va in slots:
            path = t.read(slots[va], struct.unpack_from("<Q", b, 8)[0], ".rodata")
            rels = elf.get_section_by_name(".rela" + sec.name)
            x, = rels.iter_relocations()
            assert x["r_info_type"] == 1 and x["r_offset"] == x["r_addend"] == 0
            s = elf.get_section(rels["sh_link"]).get_symbol(x["r_info_sym"])
            assert not s["st_value"] and path + bytes(1) == elf.get_section(s["st_shndx"]).data()
            data[hex(slots[va])] = path.decode()
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows, slots=slots, data=data)


if __name__ == "__main__":
    a.run(compare, Path(__file__).resolve().parent)
