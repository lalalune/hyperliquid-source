"""Compare the static error and both advance diagnostics of Stderr."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE.parent/"std-default-hook/replay.py"))
shared = h["shared"]
FN, ERROR, LOC = 0x5cad2d0, 0x64c39a8, 0x64c36c0
FILE, TEXT = 0x431c85, 0x949bf3
EDGES = {0x160: ERROR, 0x17f: 0x64c36d8, 0x192: 0x949a4e,
         0x199: LOC, 0x1ab: 0x949a27, 0x1b2: 0x64c36a8}


def build(tmp):
    std, blocks, _, names, info = h["compile_std"](tmp)
    [fn] = [s for s in blocks if s.startswith(".text.") and
            "6StderrNtNtBa_2io5Write18write_all_vectored" in s]
    fields = {int(l.split()[0], 16): l.split() for l in blocks[fn].splitlines()[2:]}
    layout = {FN: fn, 0x6500090: ".bss."+names[0xac]}
    for off, va in EDGES.items():
        _, _, kind, _, name, sign, add = fields[off]
        assert (kind, sign, add) == ("R_X86_64_PC32", "-", "4")
        layout[va] = ".data.rel.ro."+name if va == ERROR else name
    info.update(va=FN, relocations=[blocks[fn]], objects=[], links=[])
    for slot in (ERROR, LOC):
        rel = blocks[layout[slot]]
        [line] = rel.splitlines()[2:]
        pos, _, kind, _, name, sign, add = line.split()
        assert (int(pos, 16), kind, sign) == (0, "R_X86_64_64", "+")
        if slot == ERROR:
            assert add == "0"
            layout[TEXT] = ".rodata."+name
        else:
            assert (name, add) == (".rodata.str1.1", "710")
        info["links"].append(dict(slot=slot, source=rel))

    def place(base, message):
        mapping = layout.copy()
        mapping[message] = mapping.pop(TEXT)
        mapping[base] = ".rodata.str1.1"
        return h["link"](std, mapping)

    base = 0x430000
    wrong = place(base, TEXT+1)
    [addr] = [v for a, t, v in struct.iter_unpack("<QQq", wrong[".rela.dyn"])
              if a == LOC and t == 8]
    delta = addr-base
    origin = FILE-delta
    image = place(origin, TEXT)
    pool = image[f".x{origin:x}"]
    assert 0 <= delta <= len(pool)-89
    file = pool[delta:delta+89]
    assert file.endswith(b"/sys/io/io_slice/iovec.rs\0")
    info.update(origin=origin, trial_origin=base, trial=image[f".x{FN:x}"].hex())
    info["objects"].append(dict(va=FILE, data=file.hex()))
    for va, size in [(ERROR, 24), (LOC, 24), (TEXT, 28), (0x949a27, 39), (0x949a4e, 35)]:
        data = image[f".x{va:x}"]
        assert len(data) == size
        info["objects"].append(dict(va=va, data=data.hex()))
    for link in info["links"]:
        slot = link["slot"]
        key = f".x{slot:x}"
        assert image[key] == wrong[key]
        actual, bad = (TEXT, TEXT+1) if slot == ERROR else (FILE, addr)
        assert actual != bad
        link.update(record=h["relative"](image, slot, actual),
                    control=h["relative"](wrong, slot, bad))
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    h["validate"](c, rows, info)
    code = bytes.fromhex(info["trial"])
    for off, dest in EDGES.items():
        assert FN+off+4+struct.unpack_from("<i", code, off)[0] == dest
        assert code[off-3:off+4] == c.read(".text", FN+off-3, 7)
    for obj in info["objects"]:
        va, data = obj["va"], bytes.fromhex(obj["data"])
        section = ".data.rel.ro" if va in (ERROR, LOC) else ".rodata"
        assert c.read(section, va, len(data)) == data
    for link in info["links"]:
        addr, _ = c.relative[link["slot"]]
        assert c.read(".rela.dyn", addr, 24).hex() != link["control"]
        c.compare(".rela.dyn", addr, bytes.fromhex(link["record"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
