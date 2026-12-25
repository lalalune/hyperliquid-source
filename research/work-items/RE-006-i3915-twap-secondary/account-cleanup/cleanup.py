"""MIT. RE-006 #3915. Leaf landing pads through the nested order cursor."""
import json
from pathlib import Path
from balance import a, c, r, PATHS, build, follow, plain, place

HERE = Path(__file__).resolve().parent
CURSOR = 0x51e11e0
DROPS = (0x4c2d450, 0x4c2c890)


def pads(table, code):
    # These two leaf LSDAs use omitted LPStart and ULEB call sites.
    assert table[:4] == bytes.fromhex("ff9b2901")
    end = 5 + table[4]
    it = iter(table[5:end])
    def number():
        result = 0
        for shift in range(0, 35, 7):
            b = next(it)
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError("long ULEB")
    cs = r.capstone.Cs(r.capstone.CS_ARCH_X86, r.capstone.CS_MODE_64)
    ins = {i:(n, op) for i,n,op,_ in cs.disasm_lite(code, 0)}
    assert sum(x[0] for x in ins.values()) == len(code)
    rows = []
    while it.__length_hint__():
        i, n, pad, action = [number() for _ in range(4)]
        assert i in ins and (i+n in ins or i+n == len(code)) and pad in ins
        calls = [p for p, (_,op) in ins.items() if i <= p < i+n and op == "call"]
        rows.append([i, n, pad, action, calls])
    return rows


def compare(t):
    objs, elf, refs = build()
    prior = json.loads((HERE.parent/"account-leaf/comparison.json").read_text())
    assert prior["target"] == r.SHA and prior["flags"] == c.FLAGS
    rows, cursors = [], set()
    for path, drop, old in zip(PATHS, DROPS, prior["rows"], strict=True):
        leaf = path[-1]
        f = t.frames[leaf]
        assert f == old["frame"]
        code = t.read(leaf, f["end"]-leaf)
        table = t.read(f["lsda"], 48, ".gcc_except_table")
        assert code.hex() == old["target"] and table.hex() == old["lsda"]
        sites = pads(table, code)
        # Redirect only the first cleanup pad to the nested failure pad.
        bad = table.replace(bytes.fromhex("c81700"), bytes.fromhex("e01700"), 1)
        changed = pads(bad, code)
        assert changed[1][2] == 0xbe0 and changed != sites
        print(hex(leaf), sites, "redirect to +0xbe0 detected")
        assert [s[2:] for s in sites if s[2]] == [
            [0xbc8, 0, [0x5c4, 0x5dd]],
            [0xbc8, 0, [0xb45, 0xb6d, 0xb8a, 0xba5, 0xbc0]],
            [0xbe0, 1, [0xbd3]]]
        assert code[0xbc8:0xbd3].hex() == "4889c3488dbc24d0000000"
        name, edge = follow(t, elf, refs[-3], leaf, drop)
        assert edge[0] == leaf+0xbd3 and "drop_in_placeTAhj14" in name and "3Alt" in name
        row = plain(t, objs, name, drop, [0x64df4a0, CURSOR])
        free, nxt = row["fields"]
        assert free[3] == "_rjem_sdallocx" and "3AltE10dying_next" in nxt[3]
        cursors.add(nxt[3])
        row.update(leaf=f, sites=sites, table=table.hex(), landing=code[0xbc8:].hex(),
                   entry=edge, cursor=t.edge(drop, 0x96, CURSOR))
        rows.append(row)
    name, = cursors
    cursor = place(t, objs, name, CURSOR, c.DEST)
    slots = {0x64df4a0:0x635de30, 0x64df830:0x1680c10, 0x64df4c0:0x1680cab}
    assert {x["r_offset"]:x["r_addend"] for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if x["r_offset"] in slots and x["r_info_type"] == 8} == slots
    return dict(target=r.SHA, flags=c.FLAGS, rows=rows, cursor=cursor, slots=slots)


if __name__ == "__main__":
    a.run(compare, HERE)
