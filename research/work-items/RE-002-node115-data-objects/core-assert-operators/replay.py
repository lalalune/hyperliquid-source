"""Place Rust core assertion operands and compare against static ELF ranges."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
w = runpy.run_path(str(HERE.parent/"chrono-writer-relocations/replay.py"))
shared, run = w["shared"], w["run"]
FUNCTIONS = {
    0x1680500: "3fmt5write",
    0x1680d35: "19assert_failed_inner",
    0x1680e80: "9panic_fmt",
    0x1687260: "fmtRDNtB6_5DebugEL_Bx_3fmtB8_",
    0x1687590: "fmtReNtB6_7Display3fmtB8_",
    0x1688780: "9ArgumentsNtB5_7Display3fmt",
}


def core(tmp):
    _, info = w["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.core-*.rcgu.o")
    return obj, dict(core=shared["sha"](obj.read_bytes()), allocator=info["allocator"])


def link(obj, functions, ro, base):
    script = "SECTIONS { . = 0x10000; .meta : { *(.dynsym) }\n" + ro
    for a, name in sorted(functions.items()):
        script += f".f{a:x} {a:#x} : {{ *(.text.*{name}) }}\n"
    script += ".text : { *(.text*) }\n" + f".got {base:#x} : {{ *(.got) }} }}"
    tmp = obj.parent
    (tmp/"layout").write_text(script, encoding="utf-8")
    out = tmp/"core.so"
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    run(lld, "-flavor", "gnu", "-shared", "-O0", "-Bsymbolic", "--no-relax",
        "-z", "norelro", "-T", tmp/"layout", obj, "-o", out)
    raw = out.read_bytes()
    h = shared["sections"](raw)
    assert h[".got"][0] == base and all(h[f".f{a:x}"][0] == a for a in functions)
    return {name: raw[o:o+n] for name, (_, o, n) in h.items()}


def slot(image, base, dest):
    [a] = [a for a, t, d in struct.iter_unpack("<QQq", image[".rela.dyn"])
           if t == 8 and d == dest and base <= a < base+len(image[".got"])]
    return a


def build(tmp):
    obj, info = core(tmp)
    dump = run("objdump", "-dr", obj).split("Disassembly of section ")
    info["source"] = [b for b in dump if b.splitlines()[0].endswith(
        ("19assert_failed_inner:", "9ArgumentsNtB5_7Display3fmt:"))]
    info["pc32"] = next(b for b in run("readelf", "-Wr", obj).split("\n\n")
                        if ".rela.rodata." in b and "assert_failed_inner.rel" in b)
    def place(base, pool=0x4338f7-0x24f, ops=0x46e9e1):
        return link(obj, FUNCTIONS, f"""
        .pool {pool:#x} : {{ *(.rodata.str1.1) }}
        .ops {ops:#x} : {{ *(.rodata..Lanon.*.137) *(.rodata..Lanon.*.138) *(.rodata..Lanon.*.139) }}
        .delta 0x479368 : {{ *(.rodata.*assert_failed_inner.rel) }}
        .length 0x479378 : {{ *(.rodata.*assert_failed_inner.4) }}
        """, base)
    base = 0x6500000
    trial = place(base)
    shifted = place(base, ops=0x46e9e2)
    assert trial[".ops"] == shifted[".ops"] and trial[".length"] == shifted[".length"]
    def deltas(image):
        return struct.unpack("<iii", image[".delta"])
    assert tuple(v+1 for v in deltas(trial)) == deltas(shifted)
    info["shifted"] = shifted[".delta"].hex()
    info["data"] = {k: trial[k].hex() for k in (".ops", ".delta", ".length")}
    alt = place(base, 0x4317ce-0x286)
    assert trial[".pool"] == alt[".pool"]
    info["formats"] = [trial[".pool"][i:i+n].hex() for i, n in [(0x24f, 55), (0x286, 59)]]
    bodies = {k: bytearray(trial[k]) for k in (".f1680d35", ".f1688780")}
    bodies[".f1680d35"][0xe4:0xe8] = alt[".f1680d35"][0xe4:0xe8]
    info["alt"] = alt[".f1680d35"].hex()
    info["edges"] = []
    for dest, got, sec, fields in [(0x1680e80, 0x64df6b8, ".f1680d35", [0x8a, 0xea]),
                                    (0x1688780, 0x64e0b10, ".f1680d35", [0xba]),
                                    (0x1680500, 0x64df6f0, ".f1688780", [19])]:
        origin = base+got-slot(trial, base, dest)
        image = place(origin)
        assert slot(image, origin, dest) == got
        for j in fields:
            assert int(sec[2:], 16)+j+4+struct.unpack_from("<i", image[sec], j)[0] == got
            bodies[sec][j:j+4] = image[sec][j:j+4]
        info["edges"].append(dict(base=origin, slot=got, dest=dest, body=image[sec].hex()))
        if dest == 0x1688780:
            info["got"] = image[".got"][got-origin:got-origin+8].hex()
            [info["rela"]] = [r.hex() for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
                             if struct.unpack_from("<Q", r)[0] == got]
    info["trial"] = {k: trial[k].hex() for k in bodies}
    info["placed"] = {k: v.hex() for k, v in bodies.items()}
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for key, body in info["placed"].items():
        a = int(key[2:], 16)
        row = rows[hex(a)]
        assert row[3] == ".text" and c.read(".text", a, int(row[1], 16)-a).hex() == body != info["trial"][key]
        c.traces.append(row)
    for edge in info["edges"]:
        assert c.relative[edge["slot"]][1] == edge["dest"]
    for addr, data in zip([0x4338f7, 0x4317ce, 0x46e9e1, 0x479378],
                          [*info["formats"], info["data"][".ops"], info["data"][".length"]], strict=True):
        assert c.read(".rodata", addr, len(data)//2).hex() == data
    c.compare(".rodata", 0x479368, bytes.fromhex(info["data"][".delta"]))
    c.compare(".got", 0x64e0b10, bytes.fromhex(info["got"]))
    c.compare(".rela.dyn", c.relative[0x64e0b10][0], bytes.fromhex(info["rela"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
