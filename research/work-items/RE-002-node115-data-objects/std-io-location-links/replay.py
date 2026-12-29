"""Trace std io Location references through SHF_MERGE and PIE relocation."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE.parent/"std-default-hook/replay.py"))
shared = h["shared"]
FILE = 0x43870c
CALLERS = {
    0x5c7fa30: ("16small_probe_readRNtNtB6_2fs4File", {0xfb: 0x64c3018}),
    0x5caca20: ("3VechENtNtCsjrHSEGnQ3l9_3std2io5Write9write_fmt", {0x4b: 0x64c2e18}),
    0x5cad2d0: ("6StderrNtNtBa_2io5Write18write_all_vectored", {0x17f: 0x64c36d8, 0x1b2: 0x64c36a8}),
    0x5cad560: ("6StderrNtNtBa_2io5Write9write_fmt", {0x4b: 0x64c2e18}),
}


def build(tmp):
    std, blocks, _, names, info = h["compile_std"](tmp)
    del info["relocations"]
    info.update(callers=[], locations=[])
    layout = {0x6500090: ".bss."+names[0xac]}
    symbols = set()
    for va, (tag, refs) in CALLERS.items():
        [section] = [s for s in blocks if s.startswith(".text.") and tag in s]
        layout[va] = section
        rel = blocks[section]
        info["callers"].append(dict(va=va, relocations=[rel]))
        fields = {int(l.split()[0], 16): l.split() for l in rel.splitlines()[2:]}
        for off, loc in refs.items():
            _, _, kind, _, name, sign, add = fields[off]
            assert (kind, sign, add) == ("R_X86_64_PC32", "-", "4")
            assert layout.setdefault(loc, name) == name
            [line] = blocks[name].splitlines()[2:]
            pos, _, absolute, _, symbol, sign, add = line.split()
            assert (int(pos, 16), absolute, sign, add) == (0, "R_X86_64_64", "+", "0")
            symbols.add(symbol)
    [symbol] = symbols
    [sym] = [l for l in h["run"]("readelf", "-Ws", std).splitlines() if l.endswith(" "+symbol)]
    assert sym.split()[2:4] == ["74", "OBJECT"]
    info["symbol"] = sym
    [section] = [l for l in h["run"]("readelf", "-SW", std).splitlines()
                 if l.strip().startswith("["+sym.split()[6]+"] ")]
    assert ".rodata.str1.1 " in section and " AMS " in section
    info["pool"] = section

    def place(origin):
        return h["link"](std, {**layout, origin: ".rodata.str1.1"})

    base = 0x430000
    trial = place(base)
    slots = sorted(a for a in layout if 0x6400000 <= a < 0x6500000)
    [addr] = {v for a, t, v in struct.iter_unpack("<QQq", trial[".rela.dyn"])
              if a in slots and t == 8}
    offset = addr-base
    assert 0 <= offset <= len(trial[f".x{base:x}"])-74
    origin = FILE-offset
    image = place(origin)
    info.update(origin=origin, trial_origin=base, trial_addend=addr)
    filename = image[f".x{origin:x}"][offset:offset+74]
    assert filename.endswith(b"/library/std/src/io/mod.rs\0")
    info["filename"] = filename.hex()
    for va in slots:
        key = f".x{va:x}"
        data = image[key]
        assert trial[key] == data and len(data) == 24
        zero, length, line, col = struct.unpack("<QQII", data)
        assert zero == 0 and length == len(filename)-1
        info["locations"].append(dict(va=va, line=line, column=col, data=data.hex(),
            relocations=blocks[layout[va]], trial=h["relative"](trial, va, addr),
            record=h["relative"](image, va, FILE)))
    for e in info["callers"]:
        va = e["va"]
        body = image[f".x{va:x}"]
        e["trial"] = body.hex()
        for off, loc in CALLERS[va][1].items():
            assert va+off+4+struct.unpack_from("<i", body, off)[0] == loc
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    assert c.read(".rodata", FILE, 74).hex() == info["filename"]
    for e in info["callers"]:
        h["validate"](c, rows, e)
        for off in CALLERS[e["va"]][1]:
            assert bytes.fromhex(e["trial"])[off-3:off+4] == c.read(".text", e["va"]+off-3, 7)
    for e in info["locations"]:
        va = e["va"]
        assert c.read(".data.rel.ro", va, 24).hex() == e["data"]
        addr, dest = c.relative[va]
        assert dest == FILE and e["trial"] != e["record"]
        c.compare(".rela.dyn", addr, bytes.fromhex(e["record"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
