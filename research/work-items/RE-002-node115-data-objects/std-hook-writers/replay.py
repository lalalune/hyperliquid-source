"""Reconstruct both default hook writer vtables and their dynamic relocations."""
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE.parent/"std-default-hook/replay.py"))
shared = h["shared"]
METHODS = {
    0x64c3888: [0x5ca7770, 0x5ca7700, 0x5ca7750, 0x5ca7760,
                0x5cad4a0, 0x5cad2d0, 0x5cad560],
    0x64c38d8: [0x5c73ac0, 0x5ca8aa0, 0x5ca8790, 0x5ca8920,
                0x5ca8a90, 0x5ca8b10, 0x5ca8930, 0x5caca20],
}


def build(tmp):
    std, blocks, section, names, info = h["compile_std"](tmp)
    layout = {h["HOOK"]: section, 0x6500090: ".bss."+names[0xac],
              0x5c8116c: names[0x89]}
    info.update(tables=[], methods=[])
    for i, va in h["TABLES"].items():
        layout[va] = names[i]
        rel = blocks[names[i]]
        table = dict(va=va, relocations=rel, links=[])
        info["tables"].append(table)
        offsets = list(range(24, 80, 8))
        if va == 0x64c38d8:
            offsets.insert(0, 0)
        for line, dest, offset in zip(rel.splitlines()[2:], METHODS[va], offsets, strict=True):
            pos, _, kind, _, name, sign, addend = line.split()
            assert int(pos, 16) == offset and kind == "R_X86_64_64"
            assert sign == "+" and addend == "0"
            layout[dest] = name if name.startswith(".text.") else ".text."+name
            table["links"].append(dict(slot=va+offset, dest=dest))
    formats = {0x5cad560: 0x64c2ec0, 0x5caca20: 0x64c2e30}
    for va, adapter in formats.items():
        refs = {int(l.split()[0], 16): l.split()[4]
                for l in blocks[layout[va]].splitlines()[2:]}
        refs[0x65] = ".text."+refs[0x65]
        for i, addr in ((0x24, adapter), (0x44, 0x948e5d), (0x4b, 0x64c2e18),
                        (0x65, 0x5c74b90)):
            assert layout.setdefault(addr, refs[i]) == refs[i]
    image = h["link"](std, layout)
    info["message"] = image[".x948e5d"].hex()
    info["formats"] = []
    for va in formats:
        info["formats"].append(dict(va=va, placed=image[f".x{va:x}"].hex(), origins=[]))
    for off, slot in ((0x2e, 0x64df6f0), (0x56, 0x64df6b8), (0x90, 0x64df4c0)):
        def resolve(data, va):
            return va+off+4+struct.unpack_from("<i", data, off)[0]
        indexes = {resolve(image[f".x{va:x}"], va)-h["BASE"] for va in formats}
        [index] = indexes
        assert 0 <= index <= len(image[".got"])-8
        placed = h["link"](std, layout, slot-index)
        for f in info["formats"]:
            va = f["va"]
            data = placed[f".x{va:x}"]
            assert resolve(data, va) == slot
            body = bytearray.fromhex(f["placed"])
            body[off:off+4] = data[off:off+4]
            f["placed"] = body.hex()
            f["origins"].append([off, slot, slot-index])
    hook = image[f'.x{h["HOOK"]:x}']
    for i, va in (h["TABLES"] | {0x89: 0x5c8116c, 0xd4: 0x5c8116c}).items():
        assert h["resolve"](hook, i) == va
    info["hook"] = hook.hex()
    for t in info["tables"]:
        t["data"] = image[f'.x{t["va"]:x}'].hex()
        for e in t["links"]:
            e["record"] = h["relative"](image, e["slot"], e["dest"])
            rel = blocks.get(layout[e["dest"]])
            info["methods"].append(dict(va=e["dest"], trial=image[f'.x{e["dest"]:x}'].hex(),
                                        relocations=[rel] if rel else []))
    info["closure"] = dict(va=0x5c8116c, trial=image[".x5c8116c"].hex(),
                           relocations=[blocks[names[0x89]]])
    # Switching the two equal-sized write_fmt placements preserves both raw tables.
    a, b = [group[-1] for group in METHODS.values()]
    layout[a], layout[b] = layout[b], layout[a]
    other = h["link"](std, layout)
    for t, dest in zip(info["tables"], (b, a), strict=True):
        assert other[f'.x{t["va"]:x}'].hex() == t["data"]
        t["swapped"] = h["relative"](other, t["va"]+72, dest)
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for e in info["methods"]+[info["closure"]]:
        h["validate"](c, rows, e)
    for f in info["formats"]:
        h["p"]["opt"]["body"](c, rows, f["va"], bytes.fromhex(f["placed"]))
    msg = bytes.fromhex(info["message"])
    assert c.read(".rodata", 0x948e5d, len(msg)) == msg
    hook = bytes.fromhex(info["hook"])
    for i in (0x7c, 0x89, 0xcb, 0xd4):
        n = 3 if i in h["TABLES"] else 1
        assert c.read(".text", h["HOOK"]+i-n, 4+n) == hook[i-n:i+4]
    for t in info["tables"]:
        va = t["va"]
        assert c.read(".data.rel.ro", va, 80).hex() == t["data"]
        assert [v for v in range(va, va+80, 8) if v in c.relative] == [e["slot"] for e in t["links"]]
        for e in t["links"]:
            addr, dest = c.relative[e["slot"]]
            assert dest == e["dest"]
            c.compare(".rela.dyn", addr, bytes.fromhex(e["record"]))
        assert t["swapped"] != c.read(".rela.dyn", addr, 24).hex()
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
