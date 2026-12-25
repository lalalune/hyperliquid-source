"""MIT. RE-006 #3915. Live removal landing pads and nested map destruction."""
from pathlib import Path
import json
import tempfile
import subprocess
from live import a, c, r, PATHS
from balance import plain, follow
from cleanup import pads
from roots import place, symbols

HERE = Path(__file__).resolve().parent
CURSOR = 0x51e78c0
FREE = 0x64df4a0
ROOT = 0x51b9ea0


def standalone():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp)
        (p/"secondary.rs").write_bytes(r.SOURCE.read_bytes() + b"\n" + (HERE/"glue.rs").read_bytes())
        (p/"mymap.rs").write_bytes(r.MAP.read_bytes())
        subprocess.run(c.FLAGS, cwd=p, check=True)
        return {f.name:f.read_bytes() for f in p.glob("secondary.secondary.*.rcgu.o")}


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    _, objs = c.build()
    prior = json.loads((HERE.parent/"live-tree/comparison.json").read_text())
    assert prior["target"] == r.SHA and prior["flags"] == c.FLAGS
    entries, bodies = [], {}
    for (root, _, leaf, drop), old in zip(PATHS, [0, 3], strict=True):
        for va, dest, idx in [(leaf, drop, old+2), (root, ROOT, old)]:
            row = prior["rows"][idx]
            frame = t.frames[va]
            assert frame == row["frame"]
            code = t.read(va, frame["end"]-va)
            elf, raw, refs = c.cursor_object(objs, row["symbol"])
            assert code.hex() == row["target"] and raw.hex() == row["raw"]
            table = t.read(frame["lsda"], len(row["lsda"])//2, ".gcc_except_table")
            assert table.hex() == row["lsda"]
            name, edge = follow(t, elf, refs[-3], va, dest)
            assert name == row["fields"][-3][3].removeprefix(".text.")
            assert "4Live" in name and "drop_in_place" in name
            if va == leaf:
                sites = pads(table, code)
                assert [s[2:] for s in sites if s[2]] == [
                    [0xbc8, 0, [0x5c4, 0x5dd]],
                    [0xbc8, 0, [0xb45, 0xb6d, 0xb8a, 0xba5, 0xbc0]],
                    [0xbe0, 1, [0xbd3]]]
                assert code[0xbc8:0xbd3].hex() == "4889c3488dbc24d0000000"
                assert edge[0] == va+0xbd3
                bodies[dest] = plain(t, objs, name, dest, [FREE, CURSOR])
            else:
                assert table[:27].hex() == "ff9b1d01160094040000940428be0400c60405d30401cb040e0000"
                assert code[0x23e:0x246].hex() == "4889c3488d7c2468"
                assert edge[0] == va+0x246
                sites = [[0x214, 40, 0x23e, 0], [0x246, 5, 0x253, 1]]
                _, clone, rels = c.cursor_object(objs, name)
                assert len(clone) == 171 and len(rels) == 2
            entries.append(dict(frame=frame, edge=edge, symbol=name, sites=sites,
                                table=table.hex(), landing=code[0xbc8 if va == leaf else 0x23e:].hex()))
    assert entries[1]["symbol"] == entries[3]["symbol"]
    external = name.split(".llvm.")[0]
    extra = standalone()
    print("local", len(clone), "standalone", [(s["st_size"],s.name) for _,s in symbols(extra)
                                               if s.name.startswith(external)])
    bodies[ROOT] = plain(t, extra, external, ROOT, [FREE, CURSOR])
    for va, body in bodies.items():
        free, nxt = body["fields"]
        assert free[3] == "_rjem_sdallocx" and "4LiveE10dying_next" in nxt[3]
        body["call"] = t.edge(va, 0x86, CURSOR)
        assert bytes.fromhex(body["target"])[0x8b:0x93].hex() == "48837c24500075ed"
        assert "486bf070" in body["target"]
    assert {x["r_offset"]:x["r_addend"] for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if x["r_offset"] == FREE and x["r_info_type"] == 8 and not x["r_info_sym"]} == {FREE:0x635de30}
    cursor = place(t, objs, bodies[drop]["fields"][1][3], CURSOR, c.DEST)
    assert t.read(CURSOR+0xdc, 6).hex() == "41bce0040000"
    assert t.read(CURSOR+0xfa, 5).hex() == "be40050000"
    assert len({b["fields"][1][3].split(".llvm.")[0] for b in bodies.values()}) == 1
    return dict(target=r.SHA, flags=c.FLAGS, entries=entries, local_clone=clone.hex(),
                bodies=bodies, cursor=cursor)


if __name__ == "__main__":
    a.run(compare, HERE)
