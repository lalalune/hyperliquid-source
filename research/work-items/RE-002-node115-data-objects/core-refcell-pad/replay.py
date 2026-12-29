"""Static Rust core cell error dispatch through string padding and char count."""
from pathlib import Path
import json
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent/"core-assert-operators/replay.py"))
run, shared = prior["run"], prior["shared"]
PAD, COUNT = 0x167fa70, 0x1681020
MUT, REF = 0x168a570, 0x168a550
PANIC = 0x1680e80
A, B = 0x1680b70, 0x1680ba0
CODE = {PAD: "9Formatter3pad", COUNT: "14do_count_chars",
        A: "22panic_already_borrowed", B: "30panic_already_mutably_borrowed",
        MUT: "14BorrowMutErrorNtNtB7_3fmt7Display3fmt",
        REF: "11BorrowErrorNtNtB7_3fmt7Display3fmt", PANIC: "9panic_fmt"}
EDGES = {MUT: (0x64e1f08, [(A, 22)]), REF: (0x64e1f10, [(B, 22)]),
         PAD: (0x64df720, [(MUT, 17), (REF, 17)]),
         COUNT: (0x64e1ee0, [(PAD, 189)]),
         PANIC: (0x64df6b8, [(A, 43), (B, 43)])}
VECTORS = [(PAD, 0x10b, 0xd0, 0x455d90), (PAD, 0x125, 0xe0, 0x455ff0),
           (COUNT, 0x6c, 0xf0, 0x455d90), (COUNT, 0x74, 0x100, 0x455ff0),
           (COUNT, 0xf6, 0xf0, 0x455d90), (COUNT, 0xfe, 0x100, 0x455ff0),
           (COUNT, 0x252, 0x110, 0x451220)]


def build(tmp):
    [lib] = Path(run("rustc", "--print", "target-libdir").strip()).glob("libcore-*.rlib")
    run("ar", "x", "--output", tmp, lib)
    [obj] = tmp.glob("*.o")
    rel = run("readelf", "-Wr", obj).split("\n\n")
    info = dict(archive=shared["sha"](lib.read_bytes()), member=obj.name,
                object=shared["sha"](obj.read_bytes()), links=[], vectors=[],
                relocations=[b for b in rel if any(k+"'" in b.split("\n")[0] for k in CODE.values())])

    def place(got, vec=0x451000, flip=False):
        code = CODE.copy()
        if flip:
            code[MUT], code[REF] = code[REF], code[MUT]
        return prior["link"](obj, code, f"""
        .format 0x43b5f2 : {{ *(.rodata.str1.1) }}
        .vec {vec:#x} : {{ *(.rodata.cst16) }}
        .long 0x457fc0 : {{ *(.rodata.cst32) }}
        .switch 0x46d78c : {{ *(.rodata.*9Formatter3pad) }}
        .short 0x47924e : {{ *(.rodata..Lanon.*.410) }}
        """, got)

    base = 0x6500000
    first = place(base)
    bodies = {a: bytearray(first[f".f{a:x}"]) for a in CODE if a != PANIC}
    info["trial"] = {hex(a): b.hex() for a, b in bodies.items()}
    info["data"] = {hex(0x43b857): first[".format"][0x265:0x267].hex(),
                    hex(0x457fe0): first[".long"][32:64].hex(),
                    hex(0x47924e): first[".short"].hex(),
                    hex(0x46d78c): first[".switch"].hex()}

    def relocate(image, a, pos, expected):
        field = image[f".f{a:x}"][pos:pos+4]
        assert a+pos+4+struct.unpack("<i", field)[0] == expected
        bodies[a][pos:pos+4] = field
        return field.hex()

    for a, pos, off, target in VECTORS:
        image = place(base, target-off)
        field = relocate(image, a, pos, target)
        vector = image[".vec"][off:off+16].hex()
        assert info["data"].setdefault(hex(target), vector) == vector
        info["vectors"].append([a, pos, off, target, field])
    for dest, (got, sites) in EDGES.items():
        origin = base+got-prior["slot"](first, base, dest)
        image = place(origin)
        assert prior["slot"](image, origin, dest) == got
        fields = [relocate(image, a, pos, got) for a, pos in sites]
        def record(data):
            [r] = [r for (r,) in struct.iter_unpack("24s", data[".rela.dyn"])
                   if struct.unpack_from("<Q", r)[0] == got]
            return r.hex()
        i = got-origin
        entry = dict(base=origin, slot=got, dest=dest, sites=sites, fields=fields,
                     got=image[".got"][i:i+8].hex(), rela=record(image))
        if dest in (MUT, REF):
            wrong = place(origin, flip=True)
            assert wrong[".got"][i:i+8].hex() == entry["got"]
            assert wrong[f".f{sites[0][0]:x}"] == image[f".f{sites[0][0]:x}"]
            entry["swapped"] = record(wrong)
            assert entry["swapped"] != entry["rela"]
        info["links"].append(entry)
    info["placed"] = {hex(a): b.hex() for a, b in bodies.items()}
    return info


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for key, body in info["placed"].items():
        row = rows[key]
        a = int(key, 16)
        assert row[3] == ".text" and body != info["trial"][key]
        assert c.read(".text", a, int(row[1], 16)-a).hex() == body, key
        c.traces.append(row)
    for key, data in info["data"].items():
        assert data and c.read(".rodata", int(key, 16), len(data)//2).hex() == data, key
    for edge in info["links"]:
        got = edge["slot"]
        r, dest = c.relative[got]
        assert dest == edge["dest"]
        if dest != PANIC:
            c.compare(".got", got, bytes.fromhex(edge["got"]))
            c.compare(".rela.dyn", r, bytes.fromhex(edge["rela"]))
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], links_repeated=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
