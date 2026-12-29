"""Resolve the Option failure path across the Rust core/std object boundary."""
from pathlib import Path
import json
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent/"core-assert-operators/replay.py"))
run, shared = prior["run"], prior["shared"]
CODE = {0x1680c10: "6option13unwrap_failed", 0x1680e60: "9panicking5panic",
        0x1680e80: "9panicking9panic_fmt", 0x5c826c0: "17rust_begin_unwind",
        0x5c78380: "26___rust_end_short_backtraceNCNvNtB6_9panicking13panic_handler0zEB6_",
        0x5c812d0: "9panicking13panic_handler0B5_"}
EDGES = [(0x1680c10, 0x64df730, 0x1680e60), (0x1680e60, 0x64df6b8, 0x1680e80),
         (0x1680e80, 0x64e1f30, 0x5c826c0), (0x5c826c0, 0x64ec5d8, 0x5c78380)]


def objects(tmp):
    root = Path(run("rustc", "--print", "target-libdir").strip())
    inputs = {}
    members = []
    for crate in ("core", "std"):
        [lib] = root.glob(f"lib{crate}-*.rlib")
        run("ar", "x", "--output", tmp, lib)
        [obj] = tmp.glob(f"{crate}-*.o")
        members.append(obj)
        inputs[lib.name] = shared["sha"](lib.read_bytes())
        inputs[obj.name] = shared["sha"](obj.read_bytes())
    out = tmp/"combined.o"
    run("ld", "-r", "-o", out, *members)
    return out, inputs


def build(tmp):
    obj, inputs = objects(tmp)
    rel = run("readelf", "-Wr", obj).split("\n\n")
    raw = [b for b in rel if b.splitlines() and any(
        name+"'" in b.splitlines()[0] for name in CODE.values())]
    assert len(raw) == len(CODE)
    layout = ".msg 0x46e992 : { *(.rodata..Lanon.58baeeae7d5fe476157d296c9f08f803.130) }\n"
    base = 0x6500000
    trial = prior["link"](obj, CODE, layout, base)
    links = []
    for caller, got, dest in EDGES:
        first = prior["slot"](trial, base, dest)
        origin = base + got - first
        image = prior["link"](obj, CODE, layout, origin)
        assert first != got == prior["slot"](image, origin, dest)
        sec = f".f{caller:x}"
        body = image[sec]
        assert body[-6:-4] == b"\xff\x15" and body[:-4] == trial[sec][:-4]
        assert caller + len(body) + struct.unpack("<i", body[-4:])[0] == got
        [record] = [r for (r,) in struct.iter_unpack("24s", image[".rela.dyn"])
                    if struct.unpack_from("<Q", r)[0] == got]
        assert struct.unpack("<QQq", record) == (got, 8, dest)
        shifted = prior["link"](obj, {**{a: s for a, s in CODE.items() if a != dest},
                                       dest+0x1000: CODE[dest]}, layout, origin)
        assert shifted[sec] == body and prior["slot"](shifted, origin, dest+0x1000) == got
        assert record not in shifted[".rela.dyn"]
        j = got-origin
        links.append(dict(caller=caller, got=got, dest=dest, origin=origin, trial_slot=first,
                          trial=trial[sec].hex(), placed=body.hex(), record=record.hex(),
                          word=image[".got"][j:j+8].hex(), shifted_dest=dest+0x1000))
    return dict(inputs=inputs, relocations=raw, links=links, msg=trial[".msg"].hex(),
                direct=trial[".f5c78380"].hex())


def body(c, rows, va, data):
    row = rows[hex(va)]
    assert row[3] == ".text" and int(row[1], 16)-va == len(data)
    assert c.read(".text", va, len(data)) == data
    c.traces.append(row)


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    rows = {l.split()[0]: l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    assert c.read(".rodata", 0x46e992, 43).hex() == info["msg"]
    for e in info["links"]:
        body(c, rows, e["caller"], bytes.fromhex(e["placed"]))
        assert e["trial"] != e["placed"]
        va, dest = c.relative[e["got"]]
        assert dest == e["dest"]
        if e["got"] == 0x64df6b8:  # already in writer-failure-got
            assert c.read(".rela.dyn", va, 24).hex() == e["record"]
            assert c.read(".got", e["got"], 8).hex() == e["word"]
            continue
        c.compare(".got", e["got"], bytes.fromhex(e["word"]))
        c.compare(".rela.dyn", va, bytes.fromhex(e["record"]))
    direct = bytes.fromhex(info["direct"])
    body(c, rows, 0x5c78380, direct)
    assert direct[-5] == 0xe8 and 0x5c78389+struct.unpack("<i", direct[-4:])[0] == 0x5c812d0
    (HERE/"linked.hex").write_text(c.data.hex()+"\n", encoding="utf-8")
    print(json.dumps(dict(node115=shared["SHA"], builds=2, **info, fdes=c.traces,
                          windows=c.windows, rejected_flips=2*len(c.windows)), indent=2))


if __name__ == "__main__":
    main()
