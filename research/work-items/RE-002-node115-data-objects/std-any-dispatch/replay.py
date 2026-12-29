"""Follow both panic payload Any tables into the merged TypeId pool."""
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
panic = runpy.run_path(str(HERE.parent/"std-panic-payloads/replay.py"))
shared, run = panic["shared"], panic["run"]
TABLES = {591: 0x64c3e20, 813: 0x64c4120}
STR, STRING, DROP = 0x5ca55f0, 0x5ca55e0, 0x5c74660
TARGET = {STR: (6, 0x4503e0), STRING: (6, 0x454c30), DROP: (16, 0x64df4a0)}


def build(tmp):
    _, meta = panic["prior"]["w"]["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.std-*.rcgu.o")
    dump = run("readelf", "-Wr", obj).split("\n\n")
    code, records = {}, []
    for k, dests in [(591, [STR]), (813, [DROP, STRING])]:
        [block] = [b for b in dump if b.startswith("Relocation section '.rela.data.rel.ro.")
                   and f".{k}'" in b.splitlines()[0]]
        records.append(block)
        for line, dest in zip(block.splitlines()[2:], dests, strict=True):
            off, _, kind, _, name, sign, add = line.split()
            assert kind == "R_X86_64_64" and int(off, 16) == (0 if dest == DROP else 24)
            assert sign+add == "+0"
            code[dest] = name
            [rel] = [b for b in dump if b.startswith(f"Relocation section '.rela{name}'")]
            records.append(rel)
            [row] = rel.splitlines()[2:]
            assert int(row.split()[0], 16) == TARGET[dest][0]
            assert row.split()[2] == ("R_X86_64_GOTPCREL" if dest == DROP else "R_X86_64_PC32")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(pool=0x400000, got=0x6500000, swap=False):
        names = code.copy()
        if swap:
            names[STR], names[STRING] = names[STRING], names[STR]
        script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
        script += f".pool {pool:#x} : {{ *{obj.name}(.rodata.cst16) }}\n"
        for a in sorted(names):
            script += f".f{a:x} {a:#x} : {{ *{obj.name}({names[a]}) }}\n"
        script += ".text : { *(.text*) }\n"
        for k, va in TABLES.items():
            script += f".t{k} {va:#x} : {{ *{obj.name}(.data.rel.ro..Lanon.*.{k}) }}\n"
        script += f".got {got:#x} : {{ *(.got) }} }}"
        (tmp/"layout").write_text(script, encoding="utf-8")
        out = tmp/"probe"
        run(lld, "-flavor", "gnu", "-pie", "--unresolved-symbols=ignore-all", "--no-relax",
            "-e", "0", "-z", "norelro", "-T", tmp/"layout", *sorted(tmp.glob("glue*.rcgu.o")),
            panic["LIB"], "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        for name, addr in [(".pool", pool), (".got", got),
                           *((f".f{a:x}", a) for a in names), *((f".t{k}", v) for k, v in TABLES.items())]:
            assert h[name][0] == addr
        return {name: raw[o:o+n] for name, (_, o, n) in h.items()}

    trial, swapped = link(), link(swap=True)
    result = dict(std=shared["sha"](obj.read_bytes()), allocator=meta["allocator"],
                  libgcc=shared["sha"](panic["LIB"].read_bytes()), relocations=records,
                  bodies=[], tables={}, links=[])
    for a, (off, target) in TARGET.items():
        name = f".f{a:x}"
        def resolve(image):
            return a+off+4+struct.unpack_from("<i", image[name], off)[0]
        base, section = (0x6500000, ".got") if a == DROP else (0x400000, ".pool")
        index = resolve(trial)-base
        assert 0 <= index <= len(trial[section])-(8 if a == DROP else 16)
        origin = target-index
        placed = link(got=origin) if a == DROP else link(pool=origin)
        assert resolve(placed) == target and trial[name] != placed[name]
        entry = dict(va=a, target=target, trial=trial[name].hex(), origin=origin,
                     placed=placed[name].hex(), index=index)
        if a != DROP:
            entry["constant"] = placed[section][index:index+16].hex()
        result["bodies"].append(entry)

    def record(image, slot):
        [r] = [r for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
               if struct.unpack_from("<Q", r)[0] == slot]
        return r.hex()

    for k, start in TABLES.items():
        key = f".t{k}"
        assert len(trial[key]) == 32 and trial[key] == swapped[key]
        result["tables"][k] = trial[key].hex()
        for off in ([24] if k == 591 else [0, 24]):
            slot = start+off
            good, bad = record(trial, slot), record(swapped, slot)
            assert (good != bad) == (off == 24)
            result["links"].append(dict(slot=slot, record=good, swapped=bad))
    return result


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for e in info["bodies"]:
        panic["opt"]["body"](c, rows, e["va"], bytes.fromhex(e["placed"]))
        if "constant" in e:
            assert c.read(".rodata", e["target"], 16).hex() == e["constant"]
    assert info["bodies"][0]["constant"] != info["bodies"][1]["constant"]
    for k, va in TABLES.items():
        assert c.read(".data.rel.ro", va, 32).hex() == info["tables"][k]
        assert {s-va for s in c.relative if va <= s < va+32} == ({24} if k == 591 else {0, 24})
    for e in info["links"]:
        addr, dest = c.relative[e["slot"]]
        raw = bytes.fromhex(e["record"])
        assert struct.unpack("<QQq", raw) == (e["slot"], 8, dest)
        c.compare(".rela.dyn", addr, raw)
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
