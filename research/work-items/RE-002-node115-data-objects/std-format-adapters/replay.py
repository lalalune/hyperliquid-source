"""Compare the three std io adapter cycles emitted by the ThinLTO probe."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE.parent/"std-default-hook/replay.py"))
shared = h["shared"]
GROUPS = {
    "Cursor": (0x64c2de8, 0x5ca5a90, 0x5cacd00, 0x5cace30),
    "3Vec": (0x64c2e30, 0x5ca5b30, 0x5cace50, 0x5cacf40),
    "Stderr": (0x64c2ec0, 0x5ca5c70, 0x5cad190, 0x5cad230),
}
DROP = 0x5c742f0
GOT = 0x64df6f0


def build(tmp):
    std, blocks, _, names, info = h["compile_std"](tmp)
    del info["relocations"]
    layout = {0x6500090: ".bss."+names[0xac]}
    info.update(tables=[], bodies=[])
    for tag, (va, string, char, fmt) in GROUPS.items():
        [wrapper] = [s for s in blocks if tag in s and "7Adapter" in s and "9write_fmt" in s]
        pc, got = [l.split() for l in blocks[wrapper].splitlines()[2:]]
        assert int(pc[0], 16) == 9 and pc[2] == "R_X86_64_PC32"
        assert int(got[0], 16) == 15 and got[2] == "R_X86_64_GOTPCREL"
        assert got[4].endswith("4core3fmt5write")
        layout[va] = pc[4]
        rel = blocks[pc[4]]
        table = dict(va=va, relocations=rel, links=[])
        info["tables"].append(table)
        for line, off, dest in zip(rel.splitlines()[2:], (0, 24, 32, 40),
                                   (DROP, string, char, fmt), strict=True):
            pos, _, kind, _, name, sign, add = line.split()
            assert int(pos, 16) == off and (kind, sign, add) == ("R_X86_64_64", "+", "0")
            assert layout.setdefault(dest, name) == name
            table["links"].append(dict(slot=va+off, dest=dest))
        assert layout[fmt] == wrapper
    trial = h["link"](std, layout)
    for va, name in layout.items():
        if va < 0x6000000:
            info["bodies"].append(dict(va=va, trial=trial[f".x{va:x}"].hex(),
                                       relocations=[blocks[name]] if name in blocks else []))
    def slot(image, fmt):
        return fmt+19+struct.unpack_from("<i", image[f".x{fmt:x}"], 15)[0]
    [index] = {slot(trial, fmt)-h["BASE"] for *_, fmt in GROUPS.values()}
    assert 0 <= index <= len(trial[".got"])-8
    info["origin"] = GOT-index
    placed = h["link"](std, layout, GOT-index)
    for t in info["tables"]:
        va = t["va"]
        t["data"] = placed[f".x{va:x}"].hex()
        for e in t["links"]:
            e["record"] = h["relative"](placed, e["slot"], e["dest"])
        fmt = t["links"][-1]["dest"]
        data = placed[f".x{fmt:x}"]
        assert fmt+13+struct.unpack_from("<i", data, 9)[0] == va
        assert slot(placed, fmt) == GOT
        t["wrapper"] = data.hex()
    # Rotate only the three equal-sized wrapper sections.
    wrappers = [v[-1] for v in GROUPS.values()]
    rotated = wrappers[1:]+wrappers[:1]
    layout.update({d: layout[s] for s, d in zip(wrappers, rotated)})
    bad = h["link"](std, layout, GOT-index)
    for t, dest in zip(info["tables"], rotated):
        va = t["va"]
        assert bad[f".x{va:x}"].hex() == t["data"]
        t["rotated"] = h["relative"](bad, va+40, dest)
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for e in info["bodies"]:
        h["validate"](c, rows, e)
    assert c.relative[GOT][1] == 0x1680500
    for t in info["tables"]:
        va = t["va"]
        assert c.read(".data.rel.ro", va, 48).hex() == t["data"]
        assert [i for i in range(va, va+48) if i in c.relative] == [e["slot"] for e in t["links"]]
        for e in t["links"]:
            addr, dest = c.relative[e["slot"]]
            assert dest == e["dest"]
            c.compare(".rela.dyn", addr, bytes.fromhex(e["record"]))
        assert t["rotated"] != c.read(".rela.dyn", addr, 24).hex()
        h["p"]["opt"]["body"](c, rows, dest, bytes.fromhex(t["wrapper"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
