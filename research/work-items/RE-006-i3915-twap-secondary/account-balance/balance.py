"""MIT. RE-006 #3915. Follow the leaf object's own section references."""
from pathlib import Path
import struct
from leaves import a, c, r, PATHS, DEST, LEFT, RIGHT, MOVE, COPY, place

PANIC = 0x64df730
BINDINGS = {
    LEFT: [MOVE, COPY, MOVE, COPY, 0x913496, 0x649a5e8, PANIC,
           0x9134e5, 0x649a5b8, PANIC, 0x913518, 0x649a5d0, PANIC,
           0x913439, 0x649a540, PANIC],
    RIGHT: [COPY, MOVE, COPY, MOVE, 0x913496, 0x649a630, PANIC,
            0x91353f, 0x649a600, PANIC, 0x913571, 0x649a618, PANIC],
}


def plain(t, objs, name, va, dest):
    row = place(t, objs, name, va, dest)
    f = row["frame"]
    assert not f["lsda"]
    elf, _, _ = c.cursor_object(objs, name)
    rel = elf.get_section_by_name(".rela.eh_frame")
    tab = elf.get_section(rel["sh_link"])
    eh = elf.get_section(rel["sh_info"]).data()
    pc, = [x["r_offset"] for x in rel.iter_relocations()
           if x["r_info_type"] == 2 and x["r_addend"] == 0
           and tab.get_symbol(x["r_info_sym"])["st_shndx"] ==
           tab.get_symbol_by_name(name)[0]["st_shndx"]]
    u32 = lambda i: struct.unpack_from("<I", eh, i)[0]
    h = pc - 4 - u32(pc-4)
    cie = eh[h:h+4+u32(h)]
    raw = eh[pc-8:pc-4+u32(pc-8)]
    linked = bytearray(raw)
    p = f["fde"]
    struct.pack_into("<Ii", linked, 4, p+4-f["cie"], va-p-8)
    assert cie == t.read(f["cie"], len(cie), ".eh_frame")
    assert linked == t.read(p, len(raw), ".eh_frame")
    row.update(cie=cie.hex(), fde=raw.hex(), linked_fde=linked.hex())
    return row


def build():
    c.FLAGS[4] = "-Ccodegen-units=4"
    meta, objs = c.build()
    name, = [k for k in meta if "Ahj14" in k and "3Alt" in k and "remove_leaf_kv" in k]
    elf, _, refs = c.cursor_object(objs, name)
    return objs, elf, refs


def follow(t, elf, ref, leaf, va):
    x, sym = ref
    assert x["r_info_type"] == 4 and x["r_addend"] == -4 and not sym["st_value"]
    section = elf.get_section(sym["st_shndx"]).name
    assert section.startswith(".text.")
    return section[6:], t.edge(leaf, x["r_offset"]-1, va)


def compare(t):
    objs, elf, refs = build()
    rows, data = [], {}
    slots = {PANIC:0x1680e60, MOVE:"memmove", COPY:"memcpy"}
    for va, dest in BINDINGS.items():
        callers, names = [], set()
        for *_, leaf in PATHS:
            for i, d in enumerate(DEST):
                if d == va:
                    name, edge = follow(t, elf, refs[i], leaf, va)
                    names.add(name)
                    setup = t.read(edge[0]-16, 16)
                    assert (setup.endswith(bytes.fromhex("be01000000")) if i < 12
                            else bytes.fromhex("be050000004829c6") in setup)
                    callers.append([setup.hex(), edge])
        name, = names
        assert len(callers) == 4 and ("bulk_steal_left" if va == LEFT else "bulk_steal_right") in name
        row = plain(t, objs, name, va, dest)
        row["calls"] = callers
        rows.append(row)
        obj, _, fields = c.cursor_object(objs, name)
        for (x, sym), addr in zip(fields, dest, strict=True):
            if x["r_info_type"] == 9:
                assert (sym.name.endswith("5panic") if addr == PANIC else sym.name == slots[addr])
                continue
            sec = obj.get_section(sym["st_shndx"])
            b = sec.data()
            assert not sym["st_value"] and b
            location = sec.name.startswith(".data.rel.ro.")
            assert b == t.read(addr, len(b), ".data.rel.ro" if location else ".rodata")
            data[hex(addr)] = b.hex()
            if location:
                slots[addr] = 0x4344f8
                rel = obj.get_section_by_name(".rela"+sec.name)
                y, = rel.iter_relocations()
                assert y["r_info_type"] == 1 and y["r_offset"] == y["r_addend"] == 0
                s = obj.get_section(rel["sh_link"]).get_symbol(y["r_info_sym"])
                path = t.read(slots[addr], struct.unpack_from("<Q", b, 8)[0], ".rodata")
                assert not s["st_value"] and obj.get_section(s["st_shndx"]).data() == path+b"\0"
                data[hex(slots[addr])] = path.decode()
            else:
                print(hex(addr), b)
    found = {}
    for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations():
        addr = x["r_offset"]
        if addr in slots:
            if x["r_info_type"] == 8:
                assert not x["r_info_sym"]
                found[addr] = x["r_addend"]
            else:
                assert x["r_info_type"] == 6 and not x["r_addend"]
                found[addr] = t.elf.get_section_by_name(".dynsym").get_symbol(x["r_info_sym"]).name
    assert found == slots
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows, slots=slots, data=data)


if __name__ == "__main__":
    a.run(compare, Path(__file__).resolve().parent)
