"""RE-006 #3915. Outer TWAP ring removal and linked search/shift."""
from pathlib import Path
import io
import struct

import accounts as a
from accounts import c, r

SEARCH, SHIFT = 0x57f4ac0, 0x580c610
CMP, MOVE = 0x64dfb50, 0x64df568
PATHS = [(0x5a11970, 0x4dc6530, 0x4da8570, 0x51f4fe0),
         (0x5a11b80, 0x4dca730, 0x4da8440, 0x51f50f0)]


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=16"
    _, objs = c.build()
    names = {}
    for blob in objs.values():
        elf = r.ELFFile(io.BytesIO(blob))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if "Ahj14" not in s.name or s["st_size"] not in (302, 455, 566):
                continue
            section = elf.get_section(s["st_shndx"])
            assert s["st_value"] == 0 and s["st_size"] == section.data_size
            names[s.name] = section.name[6:]
    get, = [k for k in names if "7get_mut0" in k]
    remove, = [k for k in names if "6remove0" in k]
    entry, = [k for k in names if "5entry0" in k]
    shift, = [k for k in names if "9wrap_copy" in k and "3Alt" in k]
    live, = [k for k in names if "9wrap_copy" in k and "4Live" in k]
    occ, = [k for k in names if "12remove_entry" in k]
    assert names[get] == names[remove] and names[live] == shift
    rows = []
    for name, addr, slot, n, label in [(entry, SEARCH, CMP, 5, "memcmp"),
                                      (remove, SEARCH, CMP, 5, "memcmp"),
                                      (shift, SHIFT, MOVE, 9, "memmove")]:
        row = a.placed(t, objs, name, addr, [slot]*n)
        assert all(k == 9 and sym == label for _, k, _, sym, _ in row["fields"])
        rows.append(row)
    slots = {}
    for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations():
        slot = x["r_offset"]
        if slot in (CMP, MOVE):
            assert x["r_info_type"] == 6 and x["r_addend"] == 0
            slots[slot] = t.elf.get_section_by_name(".dynsym").get_symbol(x["r_info_sym"]).name
        if slot in (0x649cc20, 0x64df770):
            assert x["r_info_type"] == 8 and not x["r_info_sym"]
            slots[slot] = x["r_addend"]
    assert slots == {CMP:"memcmp", MOVE:"memmove", 0x649cc20:0x4402cd, 0x64df770:0x1680bd0}
    target_loc = t.read(0x649cc20, 24, ".data.rel.ro")
    assert struct.unpack("<QQII", target_loc) == (0, 24, 210, 39)
    path = t.read(0x4402cd, 24, ".rodata")
    elf, raw, refs = c.cursor_object(objs, occ)
    msg, location = [elf.get_section(sym["st_shndx"]).data() for _,sym in refs[2:4]]
    assert msg == t.read(0x9171b6, 20, ".rodata") == b"occupied entry index"
    assert location != target_loc and refs[1][1].name == shift
    edges = []
    for take, prune, *_ in a.PATHS:
        edges += [t.edge(take, 0x170, SEARCH), t.edge(prune, 0xba, SEARCH),
                  t.edge(prune, 0x1ac, SHIFT)]
    for caller, lookup, addr, tree in PATHS:
        edges += [t.edge(caller, 0x128, addr), t.edge(lookup, 0xf4, SEARCH),
                  t.edge(addr, 0xc5, SHIFT)]
        code = t.read(addr, t.frames[addr]["end"]-addr)
        assert len(raw) == len(code) == 302
        out = bytearray(raw)
        fields = []
        for (rel, sym), dest, kind in zip(refs, [tree, SHIFT, 0x9171b6, 0x649cc20, 0x64df770],
                                          [4, 4, 2, 2, 9], strict=True):
            i = rel["r_offset"]
            assert rel["r_info_type"] == kind and rel["r_addend"] == -4
            assert out[i:i+4] == bytes(4)
            struct.pack_into("<i", out, i, dest-addr-i-4)
            fields.append([i, kind, -4, sym.name, dest])
        assert out == code and tree in t.frames
        for i in range(len(out)):
            bad = out.copy()
            bad[i] ^= 1
            assert bad != code
        for i, *_, dest in fields:
            bad = out.copy()
            struct.pack_into("<i", bad, i, dest+8-addr-i-4)
            assert bad != code
        diff = [i for i,(x,y) in enumerate(zip(raw,code)) if x != y]
        print(hex(addr), "raw", len(raw)-len(diff), "placed", len(code), "fields", len(fields))
        rows.append(dict(frame=t.frames[addr], symbol=occ, raw=raw.hex(), target=code.hex(),
                         fields=fields, delta=diff))
    print("Location", path, location.hex(), target_loc.hex())
    return dict(target=r.SHA, flags=c.FLAGS, aliases=names, edges=edges, slots=slots, rows=rows,
                message=msg.hex(), source_location=location.hex(), target_location=target_loc.hex(),
                target_path=path.decode())


if __name__ == "__main__":
    a.run(compare, Path(__file__).resolve().parent)
