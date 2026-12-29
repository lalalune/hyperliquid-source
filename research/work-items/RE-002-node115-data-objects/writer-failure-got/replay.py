"""Compare the failure dispatch and the linked RawVec panic location."""
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
growth = runpy.run_path(str(HERE.parent/"writer-growth-got/replay.py"))
shared, prior, run, sha = (growth[k] for k in ("shared", "prior", "run", "sha"))
VA = {".a": 0x141e251, ".b": 0x141e264, ".c": 0x141e280, ".msg": 0x456d73,
      ".file": 0x44a7ae, ".loc": 0x63f3cf0}
SLOTS = [0x64df490, 0x64df6a8, 0x64df6b0, 0x64df6b8]


def build(tmp):
    _, info = prior["compile_object"](tmp, Path(sys.argv[1]))
    [obj] = tmp.glob("glue.alloc-*.rcgu.o")
    lld = Path(run("rustc", "--print", "sysroot").strip())/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    layout = (HERE/"layout.ld").read_text(encoding="utf-8")

    def link(script):
        (tmp/"script").write_text(script, encoding="utf-8")
        out = tmp/"dispatch.so"
        run(lld, "-flavor", "gnu", "-shared", "-Bsymbolic", "-O0", "-z", "norelro",
            "--no-relax", "-T", tmp/"script", obj, "-o", out)
        raw = out.read_bytes()
        h = shared["sections"](raw)
        result = {}
        for name in [*VA, ".got", ".rela.dyn"]:
            a, off, n = h[name]
            result[name] = (a, raw[off:off+n].hex())
        return result

    dump = run("objdump", "-dr", obj).replace(str(obj), obj.name)
    return dict(allocator=info["allocator"], object=sha(obj.read_bytes()),
                functions=[s for s in dump.split("Disassembly of section ") if any(
                    k in s.splitlines()[0] for k in ("handle_error", "capacity_overflow", "handle_alloc_error"))],
                relocations=run("readelf", "-Wr", obj),
                high=link(layout), low=link(layout.replace("0x64df6a0", "0x64df490")),
                shifted=link(layout.replace("0x44a7ae", "0x44a7af")))


def main():
    c = shared["Comparison"]()
    with tempfile.TemporaryDirectory(dir="work") as a, tempfile.TemporaryDirectory(dir="work") as b:
        info = build(Path(a))
        assert info == build(Path(b))
    high, low, bad = (info[k] for k in ("high", "low", "shifted"))
    rows = {int(l.split()[0], 16): l.split()[:5] for l in
            Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]}
    for name, addr in VA.items():
        assert high[name][0] == low[name][0] == addr
    for name in (".a", ".b", ".c"):
        va = VA[name]
        body = bytearray.fromhex(high[name][1])
        assert rows[va][2:4] == [str(len(body)), ".text"]
        if name == ".b":
            other = bytes.fromhex(low[name][1])
            assert body != c.read(".text", va, len(body)) != other
            assert va+21+struct.unpack_from("<i", other, 17)[0] == SLOTS[0]
            body[17:21] = other[17:21]
        assert body == c.read(".text", va, len(body))
        c.traces.append(dict(fde=rows[va], placed=body.hex()))
    assert bytes.fromhex(high[".msg"][1]) == c.read(".rodata", VA[".msg"], 17)
    for name, section in ((".file", ".rodata"), (".loc", ".data.rel.ro")):
        c.compare(section, VA[name], bytes.fromhex(high[name][1]))
    assert high[".loc"] == bad[".loc"]
    for i, slot in enumerate(SLOTS):
        image = low if i == 0 else high
        got, raw = image[".got"]
        assert slot == got+8*i
        c.compare(".got", slot, bytes.fromhex(raw)[8*i:8*i+8])
        rec = bytes.fromhex(image[".rela.dyn"][1])[24*(i+1):24*(i+2)]
        assert struct.unpack("<QQq", rec) == (slot, 8, [VA[".a"], 0x5c827a0, VA[".c"], 0x1680e80][i])
        c.compare(".rela.dyn", c.relative[slot][0], rec)
    correct = bytes.fromhex(high[".rela.dyn"][1])[:24]
    wrong = bytes.fromhex(bad[".rela.dyn"][1])[:24]
    assert correct != wrong and struct.unpack("<QQq", correct) == (VA[".loc"], 8, VA[".file"])
    c.compare(".rela.dyn", c.relative[VA[".loc"]][0], correct)
    catalog = json.loads(Path("research/catalogue/byte-coverage.json").read_text(encoding="utf-8"))["windows"]
    for addr, suffix in [(0x5c827a0, "__rust_alloc_error_handler"), (0x1680e80, "panic_fmt")]:
        [w] = [w for w in catalog if w["start"] == addr and w["label"].endswith(suffix)]
        assert w["raw_equal"] and sha(c.read(".text", addr, w["bytes"])) == w["target_body_sha256"]
        c.traces.append(w)
    c.finish(HERE, info, wrong)


if __name__ == "__main__":
    main()
