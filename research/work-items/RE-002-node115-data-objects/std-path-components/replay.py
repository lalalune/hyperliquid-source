"""One PIE link for Components, its four Locations and core slice failure."""
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
h = runpy.run_path(str(HERE.parent/"std-default-hook/replay.py"))
shared, run = h["shared"], h["run"]
BACK, PATH, FAIL = 0x5c8e790, 0x5c8e8c0, 0x16817e0
FILE, SLOT = 0x4461a8, 0x64df570
REFS = {BACK: {0x28: 0x64c3720, 0x113: 0x64c3708},
        PATH: {0x234: 0x64c36f0, 0x249: 0x64c3738}}


def link(tmp, layout, pool, got):
    script = ["SECTIONS { .meta 0x10000 : { *(.dynsym) }"]
    mapping = {**layout, pool: ".rodata.str1.1"}
    for va, name in sorted(mapping.items()):
        unit = "core" if va == FAIL else "std"
        script.append(f".x{va:x} {va:#x} : {{ *glue.{unit}-*.rcgu.o({name}) }}")
        if va == PATH:
            script.append(".text : { *(.text*) } .plt 0x63f0a40 : { *(.plt) }")
            script.append(".tdata : { *(.tdata*) } .tbss : { *(.tbss*) }")
    script.append(f".got {got:#x} : {{ *(.got) }} }}")
    (tmp/"layout").write_text("\n".join(script), encoding="utf-8")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    run(lld, "-flavor", "gnu", "-pie", "--unresolved-symbols=ignore-all", "--no-relax",
        "-e", "0", "-z", "norelro", "-T", tmp/"layout", *sorted(tmp.glob("glue*.rcgu.o")),
        h["p"]["LIB"], "-o", tmp/"probe")
    raw = (tmp/"probe").read_bytes()
    sections = shared["sections"](raw)
    assert sections[".got"][0] == got
    for va in mapping:
        start, _, size = sections[f".x{va:x}"]
        assert start == va and size
    return {s: raw[o:o+n] for s, (_, o, n) in sections.items()}


def resolve(image, va, off):
    return va+off+4+struct.unpack_from("<i", image[f".x{va:x}"], off)[0]


def build(tmp):
    std, blocks, _, _, info = h["compile_std"](tmp)
    del info["relocations"]
    [core] = tmp.glob("glue.core-*.rcgu.o")
    info.update(core=shared["sha"](core.read_bytes()), functions=[], links=[])
    layout = {}
    calls = []
    for va, suffix in [(BACK, "Components25parse_next_component_back"), (PATH, "Components7as_path")]:
        [fn] = [s for s in blocks if s.startswith(".text.") and s.endswith(suffix)]
        layout[va] = fn
        info["functions"].append(dict(va=va, relocations=[blocks[fn]]))
        for line in blocks[fn].splitlines()[2:]:
            pos, _, kind, _, name, sign, add = line.split()
            off = int(pos, 16)
            assert (sign, add) == ("-", "4")
            if kind == "R_X86_64_PC32":
                slot = REFS[va][off]
                layout[slot] = name
                [pointer] = blocks[name].splitlines()[2:]
                assert int(pointer.split()[0], 16) == 0
                assert pointer.split()[2:] == ["R_X86_64_64", "0000000000000000", ".rodata.str1.1", "+", "69c"]
                info["links"].append(dict(slot=slot, source=blocks[name]))
            elif kind == "R_X86_64_GOTPCREL":
                assert name.endswith("16slice_index_fail")
                assert layout.setdefault(FAIL, ".text.unlikely."+name) == ".text.unlikely."+name
                calls.append((va, off))
            else:
                assert va == PATH and kind == "R_X86_64_PLT32" and name == layout[BACK]
    assert len(calls) == len(info["links"]) == 4
    [rel] = [b for b in run("readelf", "-Wr", core).split("\n\n")
             if b.startswith("Relocation section '.rela"+layout[FAIL]+"'")]
    info["functions"].append(dict(va=FAIL, relocations=[rel]))
    pool, got = 0x430000, 0x64d0000
    trial = link(tmp, layout, pool, got)
    slots = {e["slot"] for e in info["links"]}
    [addr] = {v for a, t, v in struct.iter_unpack("<QQq", trial[".rela.dyn"]) if a in slots and t == 8}
    [target] = {resolve(trial, va, off) for va, off in calls}
    assert 0 <= addr-pool <= len(trial[f".x{pool:x}"])-72
    assert 0 <= target-got <= len(trial[".got"])-8
    origin, base = FILE-(addr-pool), SLOT-(target-got)
    image = link(tmp, layout, origin, base)
    file = image[f".x{origin:x}"][addr-pool:addr-pool+72]
    assert file.endswith(b"/library/std/src/path.rs\0")
    info.update(pool=origin, got=base, filename=file.hex(), initial_call_slot=target,
                initial_got_record=h["relative"](trial, target, FAIL),
                got_record=h["relative"](image, SLOT, FAIL))
    assert target != SLOT and addr != FILE
    for va, off in calls:
        assert resolve(image, va, off) == SLOT
    for off in (0xe7, 0x147, 0x1ec):
        assert resolve(image, PATH, off) == BACK
    for e in info["links"]:
        slot = e["slot"]
        data = image[f".x{slot:x}"]
        assert data == trial[f".x{slot:x}"] and len(data) == 24
        zero, n, line, col = struct.unpack("<QQII", data)
        assert zero == 0 and n == 71
        e.update(line=line, column=col, data=data.hex(), record=h["relative"](image, slot, FILE),
                 control=h["relative"](trial, slot, addr))
    for e in info["functions"]:
        key = f'.x{e["va"]:x}'
        e.update(initial=trial[key].hex(), trial=image[key].hex())
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for e in info["functions"]:
        h["validate"](c, rows, e)
        if e["va"] in REFS:
            assert e["initial"] != e["target"] == e["trial"]
    assert c.read(".rodata", FILE, 72).hex() == info["filename"]
    for e in info["links"]:
        slot = e["slot"]
        assert c.read(".data.rel.ro", slot, 24).hex() == e["data"]
        assert e["control"] != e["record"]
        c.compare(".rela.dyn", c.relative[slot][0], bytes.fromhex(e["record"]))
    assert info["initial_got_record"] != info["got_record"]
    c.compare(".rela.dyn", c.relative[SLOT][0], bytes.fromhex(info["got_record"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
