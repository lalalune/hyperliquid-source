"""MIT. RE-006 #3915. Outer live account search through leaf mutation."""
from pathlib import Path
import struct
from roots import a, c, r, place
from leaves import DEST, FREE

HERE = Path(__file__).resolve().parent
PATHS = [(0x51d8f30, 0x4d32f50, 0x4d21e20, 0x4c2cfe0),
         (0x51d8a70, 0x4d345e0, 0x4d2a110, 0x4c2c7f0)]
CMP = 0x64dfb50


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    meta, objs = c.build()
    name, = [k for k in meta if "BTreeMapAhj14" in k and "4LiveEE6remove" in k]
    slots = {FREE: 0x635de30, 0x64df830: 0x1680c10, 0x64df730: 0x1680e60,
             0x64df4c0: 0x1680cab, 0x64df6b8: 0x1680e80, 0x64a36d0: 0x430444,
             0x649a528: 0x4344f8, 0x649a648: 0x4344f8, 0x649a540: 0x4344f8,
             0x649a510: 0x4344f8, 0x649a660: 0x4344f8,
             CMP: "memcmp", 0x64df508: "memcpy", 0x64df568: "memmove"}
    found = {}
    for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations():
        va = x["r_offset"]
        if va in slots:
            if x["r_info_type"] == 8:
                assert not x["r_info_sym"]
                found[va] = x["r_addend"]
            else:
                assert x["r_info_type"] == 6 and not x["r_addend"]
                found[va] = t.elf.get_section_by_name(".dynsym").get_symbol(x["r_info_sym"]).name
    assert slots == found
    rows = []
    data = {}
    for (take, prune, collect, _), (root, track, leaf, drop) in zip(a.PATHS, PATHS, strict=True):
        search = place(t, objs, name, root, [CMP, track, FREE, 0x64a36d0, 0x64df830,
                       0x913418, 0x649a528, 0x64df730, 0x51b9ea0, 0x63f0a50, 0x64df4c0])
        search["edges"] = [t.edge(take, 0x2b8, prune), t.edge(prune, 0x3c, root),
                           t.edge(prune, 0x15b, collect)]
        guard = t.read(prune+0x41, 28)
        assert guard.hex() == "498b46184d392e0f94c14883f8200f92c220ca80fa010f857e010000"
        search["post_remove"] = guard.hex()
        fields = search["fields"]
        assert fields[0][3] == "memcmp" and "4Live" in fields[8][3]
        assert t.read(root+0x82, 11).hex() == "ba140000004c89ff41ffd4"
        assert t.read(root+0x13d, 4).hex() == "49ff4e10"
        assert t.read(root+0x14b, 5).hex() == "807c240f01"
        tracking = place(t, objs, fields[1][3], track, [leaf, leaf])
        assert "remove_kv_tracking" in tracking["symbol"]
        left, right = tracking["fields"]
        assert left[3] == right[3] and "remove_leaf_kv" in left[3] and "4Live" in left[3]
        record = place(t, objs, left[3].removeprefix(".text."), leaf, DEST + [drop, 0x63f0a50, 0x64df4c0])
        assert t.read(leaf+0xb2d, 3).hex() == "c60001"
        for row in (search, record):
            elf, _, refs = c.cursor_object(objs, row["symbol"])
            for (x, sym), field in zip(refs, row["fields"], strict=True):
                if x["r_info_type"] != 2:
                    continue
                dest = field[-1]
                if sym["st_shndx"] == "SHN_UNDEF":
                    from roots import symbols
                    (owner, sym), = [(e, s) for e, s in symbols(objs) if s.name == sym.name]
                else:
                    owner = elf
                sec = owner.get_section(sym["st_shndx"])
                b = sec.data()
                section = ".data.rel.ro" if dest in slots else ".rodata"
                assert b and not sym["st_value"] and b == t.read(dest, len(b), section)
                data[hex(dest)] = b.hex()
                if dest in slots:
                    rel = owner.get_section_by_name(".rela" + sec.name)
                    y, = rel.iter_relocations()
                    assert y["r_offset"] == 0 and y["r_info_type"] == 1
                    path = owner.get_section(rel["sh_link"]).get_symbol(y["r_info_sym"])
                    start = path["st_value"] + y["r_addend"]
                    size = struct.unpack_from("<Q", b, 8)[0]
                    source = owner.get_section(path["st_shndx"]).data()[start:start+size]
                    assert source == t.read(slots[dest], size, ".rodata")
                    data[hex(slots[dest])] = source.decode()
        rows.extend([search, tracking, record])
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows, slots=slots, data=data)


if __name__ == "__main__":
    a.run(compare, HERE)
