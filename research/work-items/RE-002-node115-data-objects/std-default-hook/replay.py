"""Static Rust std default hook and output paths on node 115."""
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
p = runpy.run_path(str(HERE.parent/"std-panic-payloads/replay.py"))
shared, run = p["shared"], p["run"]
HOOK, BASE = 0x5c9b059, 0x64d0000
TABLES = {0x7c: 0x64c3888, 0xcb: 0x64c38d8}
DIRECT = {0x89: 0x5c8116c, 0xe0: 0x5c740a0}
SLOTS = {0x2a: (0x64ec928, 0x5c9af30), 0x49: (0x64ec938, 0x5c9b290),
         0x68: (0x64ec940, 0x5c9b500), 0xac: (0x64dfe90, 0x6500090),
         0x10e: (0x64ec630, 0x5c98a80), 0x124: (0x64e06a8, 0x5c843b0),
         0x12f: (0x64e06b0, 0x5c9f140)}


def compile_std(tmp):
    _, meta = p["prior"]["w"]["compile_object"](tmp, Path(sys.argv[1]))
    [std] = tmp.glob("glue.std-*.rcgu.o")
    blocks = {b.split("'")[1][5:]: b for b in run("readelf", "-Wr", std).split("\n\n")
              if b.startswith("Relocation section '.rela.")}
    [section] = [s for s in blocks if s.startswith(".text.") and s.endswith("12default_hook")]
    names = {int(l.split()[0], 16): l.split()[4] for l in blocks[section].splitlines()[2:]}
    assert len(names) == 17
    return std, blocks, section, names, dict(std=shared["sha"](std.read_bytes()),
        allocator=meta["allocator"], libgcc=shared["sha"](p["LIB"].read_bytes()),
        relocations=blocks[section])


def link(std, layout, base=BASE):
    tmp = std.parent
    script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
    for va, name in sorted(layout.items()):
        if va == 0x6500090:
            script += f".got {base:#x} : {{ *(.got) }}\n"
        script += f".x{va:x} {va:#x} : {{ *{std.name}({name}) }}\n"
        if va == max(a for a in layout if a < 0x6300000):
            script += ".text : { *(.text*) }\n.plt 0x63f0a40 : { *(.plt) }\n"
            script += ".tdata : { *(.tdata*) }\n"
            script += f".tbss : {{ *(EXCLUDE_FILE (*{std.name}) .tbss*) *{std.name}(.tbss.*17LOCAL_PANIC_COUNT*) . += 0x430; }}\n"
    script += "}"
    (tmp/"layout").write_text(script, encoding="utf-8")
    out = tmp/"probe"
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    run(lld, "-flavor", "gnu", "-pie", "--unresolved-symbols=ignore-all", "--no-relax",
        "-e", "0", "-z", "norelro", "-T", tmp/"layout", *sorted(tmp.glob("glue*.rcgu.o")),
        p["LIB"], "-o", out)
    raw = out.read_bytes()
    h = shared["sections"](raw)
    assert h[".got"][0] == base
    for va in layout:
        start, _, size = h[f".x{va:x}"]
        assert start == va and size
    return {name: raw[o:o+n] for name, (_, o, n) in h.items()}


def relative(image, addr, dest):
    [r] = [r for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
           if struct.unpack_from("<Q", r)[0] == addr]
    assert struct.unpack("<QQq", r) == (addr, 8, dest)
    return r.hex()


def resolve(data, i):
    return HOOK+i+4+struct.unpack_from("<i", data, i)[0]


def build(tmp):
    std, blocks, section, names, info = compile_std(tmp)
    layout = {HOOK: section, **{a: names[i] for i, a in (TABLES | DIRECT).items()}}
    for i, (_, dest) in SLOTS.items():
        layout[dest] = (".bss." if i == 0xac else ".text.*")+names[i]
    trial = link(std, layout)
    key = f".x{HOOK:x}"
    body = bytearray(trial[key])
    info.update(trial=body.hex(), links=[], callees=[], tables=[])
    for i, va in (TABLES | DIRECT | {0x15f: 0x63f0a50}).items():
        for j in names:
            if names[j] == names[i]:
                assert resolve(body, j) == va
    assert struct.unpack_from("<i", body, 0x21)[0] == -0x460
    for i, (addr, dest) in SLOTS.items():
        k = resolve(trial[key], i)-BASE
        assert 0 <= k <= len(trial[".got"])-8
        image = link(std, layout, addr-k)
        fields = [j for j in names if names[j] == names[i]]
        for j in fields:
            assert resolve(image[key], j) == addr
            body[j:j+4] = image[key][j:j+4]
        info["links"].append(dict(slot=addr, dest=dest, fields=fields, origin=addr-k,
            record=relative(image, addr, dest), word=image[".got"][k:k+8].hex()))
    info["placed"] = body.hex()
    for va, name in layout.items():
        if va in (HOOK, 0x6500090):
            continue
        data = trial[f".x{va:x}"].hex()
        if va in TABLES.values():
            info["tables"].append(dict(va=va, data=data))
        else:
            rel = [b for s, b in blocks.items() if s.endswith(name.split("*")[-1])]
            assert len(rel) <= 1
            info["callees"].append(dict(va=va, trial=data, relocations=rel))
    return info


def validate(c, rows, e):
    va = e["va"]
    row = rows[hex(va)]
    trial = bytes.fromhex(e["trial"])
    assert row[3] == ".text" and int(row[1], 16)-va == len(trial), (row, len(trial))
    target = c.read(".text", va, len(trial))
    mask = set()
    for rel in e["relocations"]:
        for line in rel.splitlines()[2:]:
            off, _, kind, *_ = line.split()
            assert kind in ("R_X86_64_"+k for k in ("PC32", "GOTPCREL", "PLT32", "TPOFF32", "GOTTPOFF")), kind
            i = int(off, 16)
            assert 0 < i <= len(trial)-4
            mask.update(range(i, i+4))
    diff = [i for i in range(len(trial)) if trial[i] != target[i]]
    e["outside"] = sorted(set(diff)-mask)
    assert e["outside"] == ([91] if va == 0x5c9af30 else [])
    if va == 0x5c9af30:
        assert (trial[91], target[91]) == (0xb5, 0x95)
    e.update(fde=row, target=target.hex(), differences=diff, unmasked=len(trial)-len(mask))


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    body = bytes.fromhex(info["placed"])
    p["opt"]["body"](c, rows, HOOK, body)
    trial = bytes.fromhex(info["trial"])
    diff = [i for i in range(len(body)) if body[i] != trial[i]]
    assert diff and set(diff) <= {i+j for e in info["links"] for i in e["fields"] for j in range(4)}
    info["differences"] = diff
    for e in info["tables"]:
        assert c.read(".data.rel.ro", e["va"], 80).hex() == e["data"]
    for e in info["links"]:
        addr, dest = c.relative[e["slot"]]
        assert dest == e["dest"]
        if dest != 0x6500090:  # already measured by std-hook-links
            c.compare(".got", e["slot"], bytes.fromhex(e["word"]))
            c.compare(".rela.dyn", addr, bytes.fromhex(e["record"]))
    for e in info["callees"]:
        validate(c, rows, e)
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
