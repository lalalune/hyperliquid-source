"""RE-006 #3915. TWAP occupied tree entry and predecessor dispatch."""
from pathlib import Path
import io
import struct

import accounts as a
from accounts import c, r, check

HERE = Path(__file__).resolve().parent
PATHS = [(0x4da8570, 0x51f4fe0, 0x4d37400, 0x4d25fe0),
         (0x4da8440, 0x51f50f0, 0x4d32190, 0x4d17e10)]


def symbols(objs):
    for blob in objs.values():
        elf = r.ELFFile(io.BytesIO(blob))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_size"]:
                yield elf, s


def definition(objs, name):
    (elf, s), = [(e, s) for e, s in symbols(objs) if s.name == name]
    assert s["st_value"] == 0
    return elf.get_section(s["st_shndx"]).data()


def metadata(elf, name):
    rel = elf.get_section_by_name(".rela.eh_frame")
    tab = elf.get_section(rel["sh_link"])
    eh = elf.get_section(rel["sh_info"]).data()
    refs = {x["r_offset"]: tab.get_symbol(x["r_info_sym"])
            for x in rel.iter_relocations() if x["r_info_type"] == 2 and not x["r_addend"]}
    pc, = [i for i, s in refs.items() if isinstance(s["st_shndx"], int)
           and elf.get_section(s["st_shndx"]).name == ".text." + name and not s["st_value"]]
    ls = refs[pc+9]
    exc = elf.get_section(ls["st_shndx"])
    assert not ls["st_value"] and not elf.get_section_by_name(".rela" + exc.name)
    h = pc-4-check.u32(eh, pc-4)
    assert refs[h+19].name == "DW.ref.rust_eh_personality"
    return eh[h:h+32], eh[pc-8:pc-4+check.u32(eh, pc-8)], exc.data()


def place(t, objs, name, va, dests):
    elf, raw, refs = c.cursor_object(objs, name)
    frame = t.frames[va]
    code = t.read(va, frame["end"]-va)
    assert len(code) == len(raw)
    fields = []
    out = bytearray(raw)
    for (rel, sym), dest in zip(refs, dests, strict=True):
        k, i = rel["r_info_type"], rel["r_offset"]
        assert k in (2, 4, 9) and rel["r_addend"] == -4 and raw[i:i+4] == bytes(4)
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        if k == 4:
            assert raw[i-1] == 232 and (dest in t.frames or dest == 0x63f0a50)
        fields.append([i, k, -4, label, dest])
        struct.pack_into("<i", out, i, dest-va-i-4)
    assert out == code, [(i,x,y) for i,(x,y) in enumerate(zip(out,code)) if x != y][:10]
    for i in range(len(code)):
        bad = out.copy()
        bad[i] ^= 1
        assert bad != code
    for i, *_, dest in fields:
        bad = out.copy()
        struct.pack_into("<i", bad, i, dest+8-va-i-4)
        assert bad != code
    diff = [i for i,(x,y) in enumerate(zip(raw,code)) if x != y]
    print(hex(va), "raw", len(raw)-len(diff), "placed", len(code), "fields", len(fields))
    row = dict(frame=frame, symbol=name, raw=raw.hex(), target=code.hex(), fields=fields, delta=diff)
    if frame["lsda"]:
        a.unwind(t, row, {name:(raw, None, *metadata(elf, name))})
    return row


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    _, objs = c.build()
    name, = [s.name for _,s in symbols(objs) if "OccupiedEntryAhj14" in s.name
             and "3AltEE9remove_kv" in s.name]
    rows = []
    for caller, root, tracking, leaf in PATHS:
        row = place(t, objs, name, root, [tracking, 0x64df4a0, 0x64a36d0, 0x64df830,
                    0x913418, 0x649a528, 0x64df730, 0x51ba0c0, 0x63f0a50, 0x64df4c0])
        row["caller"] = t.edge(caller, 0x17, root)
        f = row["fields"]
        assert "drop_in_placeI" in f[7][3] and "L1Map" in f[7][3]
        assert "remove_kv_tracking" in f[0][3]
        body = place(t, objs, f[0][3], tracking, [leaf, leaf])
        assert all("remove_leaf_kv" in x[3] for x in body["fields"])
        rows.extend([row, body])
    slots = {0x649a528:0x4344f8, 0x64a36d0:0x430444, 0x64df4a0:0x635de30,
             0x64df4c0:0x1680cab, 0x64df730:0x1680e60, 0x64df830:0x1680c10}
    assert {x["r_offset"]: x["r_addend"]
            for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if x["r_info_type"] == 8 and x["r_offset"] in slots} == slots
    data = {}
    for i, va in [(2,0x64a36d0), (4,0x913418), (5,0x649a528)]:
        b = definition(objs, f[i][3])
        section = ".rodata" if i == 4 else ".data.rel.ro"
        target = t.read(va, len(b), section)
        if i != 4:
            path = t.read(slots[va], struct.unpack_from("<Q", b, 8)[0], ".rodata")
            print(hex(va), path)
            assert any(path in obj for obj in objs.values())
            data[hex(slots[va])] = path.decode()
        assert b == target
        data[hex(va)] = b.hex()
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows, data=data, slots=slots)


if __name__ == "__main__":
    a.run(compare, HERE)
