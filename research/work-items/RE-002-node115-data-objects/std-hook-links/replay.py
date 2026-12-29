"""Link the panic hook against placed std/core sections, offline."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
p = runpy.run_path(str(HERE.parent/"std-panic-payloads/replay.py"))
shared, run, hook = p["shared"], p["run"], p["HOOK"]
GOT = {0x2d: (0x64ec948, 0x5c9f150), 0x3c: (0x64ec5a8, 0x64fffc8),
       0x91: (0x64ec930, 0x5c9b059), 0xea: (0x64ec6f8, 0x5c825b0),
       0xf7: (0x64ec6d0, 0x5c844a0), 0x1c2: (0x64e02e8, 0x5c9b050),
       0x1d8: (0x64df4c0, 0x1680cab)}
DIRECT = {0xcd: 0x5c74110, 0x115: 0x5ca7310, 0x128: 0x5ca73a0,
          0x13c: 0x5cad560, 0x183: 0x5ca7380, 0x1bc: 0x5c731f0}
STRINGS = {0x133: (0x447421, 34), 0x18e: (0x44c08b, 71)}
BASE, POOL = 0x6480000, 0x400000


def resolve(image, i):
    return hook+i+4+struct.unpack_from("<i", image[".hook"], i)[0]


def build(tmp):
    _, meta = p["prior"]["w"]["compile_object"](tmp, Path(sys.argv[1]))
    [std] = tmp.glob("glue.std-*.rcgu.o")
    [core] = tmp.glob("glue.core-*.rcgu.o")
    dumps = {o: run("readelf", "-Wr", o).split("\n\n") for o in (std, core)}
    [block] = [b for b in dumps[std] if "15panic_with_hook'" in b.split("\n")[0]
               and b.startswith("Relocation section '.rela.text.")]
    names = {int(l.split()[0], 16): l.split()[4] for l in block.splitlines()[2:]}
    assert len(names) == 23
    layout = {hook: f"*{std.name}(.text.*15panic_with_hook)"}
    for i, va in DIRECT.items():
        layout[va] = f"*{std.name}({names[i]})"
    for i, (_, va) in GOT.items():
        if i != 0x3c:
            obj = core if i == 0x1d8 else std
            layout[va] = f"*{obj.name}(.text.*{names[i]})"
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(base=BASE, pool=POOL, pad=0x430, shift=0):
        script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n"
        script += f".pool {pool:#x} : {{ *{std.name}(.rodata.str1.1) }}\n"
        script += f".msg 0x949bb4 : {{ *{std.name}({names[0x1a4]}) }}\n"
        for va, pattern in sorted(layout.items()):
            key = ".hook" if va == hook else f".f{va:x}"
            script += f"{key} {va:#x} : {{ {pattern} }}\n"
        script += ".text : { *(.text*) }\n.plt 0x63f0a40 : { *(.plt) }\n"
        script += ".tdata : { *(.tdata*) }\n"
        script += f".tbss : {{ *(EXCLUDE_FILE (*{std.name}) .tbss*) *{std.name}(.tbss.{names[0xd5]}) . += {pad:#x}; }}\n"
        script += f".got {base:#x} : {{ *(.got) }}\n"
        script += f".state {0x64fffc8+shift:#x} : {{ *{std.name}(.bss.{names[0x3c]}) }}\n"
        script += f".count 0x6500090 : {{ *{std.name}(.bss.*18GLOBAL_PANIC_COUNT) }} }}"
        (tmp/"layout").write_text(script, encoding="utf-8")
        out = tmp/"probe"
        run(lld, "-flavor", "gnu", "-pie", "--unresolved-symbols=ignore-all", "--no-relax",
            "-e", "0", "-z", "norelro", "-T", tmp/"layout", *sorted(tmp.glob("glue*.rcgu.o")),
            p["LIB"], "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        assert h[".count"][0::2] == (0x6500090, 8)
        assert h[".state"][0::2] == (0x64fffc8+shift, 24)
        assert h[".got"][0] == base and h[".pool"][0] == pool and h[".hook"][0] == hook
        assert all(h[f".f{va:x}"][0] == va for va in layout if va != hook)
        return {name: raw[o:o+n] for name, (_, o, n) in h.items()}

    trial = link()
    body = bytearray(trial[".hook"])
    result = dict(std=shared["sha"](std.read_bytes()), core=shared["sha"](core.read_bytes()),
                  libgcc=shared["sha"](p["LIB"].read_bytes()), allocator=meta["allocator"],
                  relocations=block, trial=body.hex(), links=[], strings=[], callees=[])
    for i, va in DIRECT.items():
        for j in names:
            if names[i] == names[j]:
                assert resolve(trial, j) == va
    assert resolve(trial, 0x1d2) == 0x63f0a50
    assert resolve(trial, 0x1a4) == 0x949bb4 and len(trial[".msg"]) == 45
    result["message"] = trial[".msg"].hex()
    for i, (va, n) in STRINGS.items():
        index = resolve(trial, i)-POOL
        assert 0 <= index <= len(trial[".pool"])-n
        image = link(pool=va-index)
        assert resolve(image, i) == va
        body[i:i+4] = image[".hook"][i:i+4]
        result["strings"].append(dict(va=va, origin=va-index, data=image[".pool"][index:index+n].hex()))

    def record(image, addr, dest):
        [r] = [r for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
               if struct.unpack_from("<Q", r)[0] == addr]
        assert struct.unpack("<QQq", r) == (addr, 8, dest)
        return r.hex()

    for i, (addr, dest) in GOT.items():
        index = resolve(trial, i)-BASE
        assert 0 <= index <= len(trial[".got"])-8
        origin = addr-index
        image = link(base=origin)
        fields = [j for j in names if names[i] == names[j]]
        for j in fields:
            assert resolve(image, j) == addr
            body[j:j+4] = image[".hook"][j:j+4]
        entry = dict(slot=addr, dest=dest, origin=origin, fields=fields,
                     word=image[".got"][index:index+8].hex(), record=record(image, addr, dest))
        if i == 0x3c:
            alt = link(base=origin, shift=8)
            assert alt[".hook"] == image[".hook"]
            entry["shifted"] = record(alt, addr, dest+8)
        result["links"].append(entry)
    # The count increment has a single GOT reference and three TLS operands.
    inc, addr, dest = 0x5c9f150, 0x64dfe90, 0x6500090
    index = inc+7+struct.unpack_from("<i", trial[".f5c9f150"], 3)[0]-BASE
    assert 0 <= index <= len(trial[".got"])-8
    placed = link(base=addr-index)
    count = placed[".f5c9f150"]
    assert inc+7+struct.unpack_from("<i", count, 3)[0] == addr
    assert [struct.unpack_from("<i", count, i)[0] for i in (19, 31, 40)] == [-0x458, -0x460, -0x458]
    result["count"] = count.hex()
    result["links"].append(dict(slot=addr, dest=dest, origin=addr-index, fields=[3], caller=inc,
                                word=placed[".got"][index:index+8].hex(), record=record(placed, addr, dest)))
    result["placed"] = body.hex()
    result["tls"] = struct.unpack_from("<i", body, 0xd5)[0]
    alt = link(pad=0x440)
    result["alternate_tls"] = struct.unpack_from("<i", alt[".hook"], 0xd5)[0]
    for va in sorted(layout.keys()-{hook}):
        obj = core if va == 0x1680cab else std
        symbol = layout[va].split("(")[1][:-1].split("*")[-1]
        rels = [b for b in dumps[obj] if b.startswith("Relocation section '.rela.text.")
                and symbol+"'" in b.splitlines()[0]]
        assert len(rels) <= 1
        result["callees"].append(dict(va=va, trial=trial[f".f{va:x}"].hex(), relocations=rels))
    return result


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    body = bytes.fromhex(info["placed"])
    assert info["tls"] == -0x458 and info["alternate_tls"] == -0x468
    p["opt"]["body"](c, rows, hook, body)
    p["opt"]["body"](c, rows, 0x5c9f150, bytes.fromhex(info["count"]))
    trial = bytes.fromhex(info["trial"])
    changes = [i for i in range(len(body)) if body[i] != trial[i]]
    fields = set(STRINGS) | set(GOT) | {0xf1}
    assert changes and set(changes) <= {i+j for i in fields for j in range(4)}
    info["differences"] = changes
    for e in info["strings"]:
        data = bytes.fromhex(e["data"])
        assert c.read(".rodata", e["va"], len(data)) == data
    assert c.read(".rodata", 0x949bb4, 45).hex() == info["message"]
    for e in info["links"]:
        addr, dest = c.relative[e["slot"]]
        assert dest == e["dest"]
        c.compare(".got", e["slot"], bytes.fromhex(e["word"]))
        c.compare(".rela.dyn", addr, bytes.fromhex(e["record"]))
    for e in info["callees"]:
        va = e["va"]
        row = rows[hex(va)]
        trial = bytes.fromhex(e["trial"])
        assert row[3] == ".text" and int(row[1], 16)-va == len(trial)
        target = c.read(".text", va, len(trial))
        mask = set()
        for rel in e["relocations"]:
            for line in rel.splitlines()[2:]:
                off, _, kind, *_ = line.split()
                assert kind in ("R_X86_64_"+k for k in ("PC32", "GOTPCREL", "PLT32", "TPOFF32"))
                i = int(off, 16)
                assert 0 < i <= len(trial)-4
                mask.update(range(i, i+4))
        diff = [i for i in range(len(trial)) if trial[i] != target[i]]
        assert set(diff) <= mask
        e.update(fde=row, target=target.hex(), differences=diff, unmasked=len(trial)-len(mask))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
