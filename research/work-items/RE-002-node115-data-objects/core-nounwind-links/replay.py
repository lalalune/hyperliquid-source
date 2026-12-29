"""Static core links for the cleanup and cannot-unwind paths."""
from pathlib import Path
import json
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
w = runpy.run_path(str(HERE.parent/"chrono-writer-relocations/replay.py"))
shared, run = w["shared"], w["run"]
# Object section suffix, code VA, call displacement offset, GOT slot, destination
edges = [
    ("14panic_nounwind", 0x1680c90, 23, 0x64e1f20, 0x1680d00),
    ("16panic_in_cleanup", 0x1680cab, 16, 0x64e1f28, 0x1680e40),
    ("18panic_nounwind_fmt", 0x1680d00, 49, 0x64e0588, 0x1680e23),
    ("19panic_cannot_unwind", 0x1680e23, 16, 0x64e1f18, 0x1680c90),
    ("26panic_nounwind_nobacktrace", 0x1680e40, 26, 0x64e1f20, 0x1680d00),
]


def build(tmp):
    _, info = w["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.core-*.rcgu.o")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    dump = run("objdump", "-dr", obj).split("Disassembly of section ")
    result = dict(core=shared["sha"](obj.read_bytes()), allocator=info["allocator"],
                  functions=[], links=[], locations=[])
    script = """SECTIONS { . = 0x10000; .meta : { *(.dynsym) }
    .pool 0x445867 : { *(.rodata.str1.1) }
    .cleanup 0x46e9bd : { *(.rodata..Lanon.*.135) }
    .cannot 0x46e9ec : { *(.rodata..Lanon.*.142) }
    """
    for name, a, *_ in edges:
        script += f".f{a:x} {a:#x} : {{ *(.text.*{name}) }}\n"
    script += """.text : { *(.text*) }
    .locations 0x6407a20 : { *(.data.rel.ro..Lanon.*.133) *(.data.rel.ro..Lanon.*.143) }
    """

    def link(base):
        (tmp/"script").write_text(script + f".got {base:#x} : {{ *(.got) }} }}", encoding="utf-8")
        out = tmp/"core.so"
        run(lld, "-flavor", "gnu", "-shared", "-O0", "-Bsymbolic", "--no-relax",
            "-z", "norelro", "-T", tmp/"script", obj, "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        assert h[".got"][0] == base
        def get(key):
            _, off, size = h[key]
            return raw[off:off+size]
        return get

    base = 0x6500000
    first = link(base)
    def rela(get, slot):
        [row] = [r for r in struct.iter_unpack("<QQq", get(".rela.dyn")) if r[0] == slot]
        return struct.pack("<QQq", *row).hex()
    for i in range(2):
        a = 0x6407a20+24*i
        result["locations"].append([a, first(".locations")[24*i:24*i+24].hex(), rela(first, a)])
    result["messages"] = [first(s).hex() for s in (".cleanup", ".cannot")]
    for name, a, j, slot, dest in edges:
        [block] = [b for b in dump if b.splitlines()[0].endswith(name+":")]
        result["functions"].append(block)
        sec = f".f{a:x}"
        def resolve(body):
            return a+j+4+struct.unpack_from("<i", body, j)[0]
        trial = resolve(first(sec))
        origin = base+slot-trial
        placed = link(origin)
        assert resolve(placed(sec)) == slot and trial != slot
        assert rela(placed, slot) == struct.pack("<QQq", slot, 8, dest).hex()
        body = bytearray(placed(sec))
        if a == 0x1680d00:
            # Position the undefined symbol's GOT entry independently.
            def external(data):
                return a+45+struct.unpack_from("<i", data, 41)[0]
            start = base+0x64e1f30-external(first(sec))
            other = link(start)
            assert external(other(sec)) == 0x64e1f30
            result["external"] = dict(base=start, linked=other(sec).hex())
            body[41:45] = other(sec)[41:45]
        result["links"].append(dict(origin=origin, trial=first(sec).hex(), body=body.hex(),
                                    before=rela(first, trial), after=rela(placed, slot),
                                    got=placed(".got")[slot-origin:slot-origin+8].hex()))
    assert len({result["links"][i]["origin"] for i in (0, 1, 3, 4)}) == 1
    return result


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for a, data, rec in info["locations"]:
        assert c.read(".data.rel.ro", a, 24).hex() == data
        c.compare(".rela.dyn", c.relative[a][0], bytes.fromhex(rec))
    for a, data in zip((0x46e9bd, 0x46e9ec), info["messages"]):
        assert c.read(".rodata", a, len(data)//2).hex() == data
    for (_, va, j, slot, dest), r in zip(edges, info["links"], strict=True):
        body = bytes.fromhex(r["body"])
        assert rows[va][2:4] == [str(len(body)), ".text"]
        actual = c.read(".text", va, len(body))
        assert actual == body
        assert actual.hex() != r["trial"] and r["before"] != r["after"]
        c.traces.append(rows[va])
        c.compare(".got", slot, bytes.fromhex(r["got"]))
        c.compare(".rela.dyn", c.relative[slot][0], bytes.fromhex(r["after"]))
    c.finish(HERE, info, bytes.fromhex(info["links"][0]["before"]))


if __name__ == "__main__":
    main()
