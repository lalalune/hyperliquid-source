"""MIT. Static comparison of the interest cleanup pair, using r2a's ELF readers."""
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[3]
items = root / "research/work-items"
sys.path.insert(0, str(items / "RE-015-i3921-profiled-reads-r2a-115"))
import verify as v

source = (items / "RE-015-i3921-interest-map-unwind/probe.rs").read_bytes()
v.need(v.sha(source) == "4f633c0668989b9123700d1860934c5c9822ff23210e6cb8c665c79815edc638", "probe")
version = subprocess.check_output(["rustc", "-V"], text=True).strip()
v.need(version == "rustc 1.95.0 (59807616e 2026-04-14)", version)
node = v.Node()
v.need(v.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target")
print(version, v.SHA, v.sha(source))
wrapper, tree = 0x29eb680, 0x246f720
site = 0x2a37d0e
call = node.read(site, 5)
v.need(node.extent(0x2a37270) == 2891 and call[0] == 232 and
       site + 5 + int.from_bytes(call[1:], "little", signed=True) == wrapper, "reader edge")
print(hex(site), call.hex(), "->", hex(wrapper))


def compile_pair(units, rust):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "probe.rs").write_bytes(rust)
        args = ["rustc", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
                "--crate-type", "staticlib", "--emit=obj", "-Copt-level=3",
                "-Coverflow-checks=true", "-Clto=thin", f"-Ccodegen-units={units}",
                "-Csave-temps", "probe.rs"]
        print(" ".join(args), v.sha(rust))
        subprocess.run(args, cwd=tmp, check=True)
        funcs = [entry for obj in sorted(path.glob("probe.probe.*.rcgu.o"))
                 for entry in v.Obj(obj).funcs()]
        outer, = [f for name, f in funcs if name == "second"]
        target = outer["rel"][-1]["symbol"].removeprefix(".text.")
        inner, = [f for name, f in funcs if name == target]
        v.need("5probe4tree" in target, target)
        print("second ->", target)
        return outer, inner


def compare(addr, f):
    body, cfi, lsda, aug = node.func(addr, len(f["lsda"]))
    v.need(len(body) == len(f["body"]) == (62 if addr == wrapper else 849), "extent")
    v.need((cfi, lsda, aug) == (f["cfi"], f["lsda"], f["augmentation"]), "unwind")
    print(hex(addr), "object", v.sha(f["body"]), "ELF", v.sha(body),
          "CFI", cfi.hex(), aug, "LSDA bytes", len(lsda))
    refs = ([(48, 9, 0x64df4a0), (58, 4, tree)] if addr == wrapper else
            [(x, 9, 0x64df4a0) for x in (51, 694, 785, 828)] +
            [(835, 2, 0x642fba8), (841, 9, 0x64df830)])
    for r, (off, kind, dest) in zip(f["rel"], refs, strict=True):
        v.need((r["offset"], r["kind"], r["addend"]) == (off, kind, -4), "RELA")
        disp = struct.unpack_from("<i", body, off)[0]
        v.need(addr + off + 4 + disp == dest, "destination")
        if kind == 9:
            alloc = dest == 0x64df4a0
            v.need(node.rel[dest] == (0x635de30 if alloc else 0x1680c10), "slot")
            v.need(r["symbol"] == "_rjem_sdallocx" if alloc else
                   r["symbol"].endswith("13unwrap_failed"), "GOT symbol")
        if kind == 2:
            loc = r["object"]
            v.need(loc["kind"] == "location" and node.object(dest, loc) == loc, "location")
            print(loc)
        print(off, kind, -4, hex(dest), hex(node.rel[dest]) if kind == 9 else "-", r["symbol"])
    result = v.fixed_compare(f["body"], body, f["rel"])
    print(result)
    return result["non_relocation_difference_offsets"]


def measure(units, rust):
    outer, inner = compile_pair(units, rust)
    v.need(compare(wrapper, outer) == [], "wrapper")
    diffs = compare(tree, inner)
    if units == 2:
        offsets = (307, 673, 731)
        def loads(body):
            return [struct.unpack_from("<i", body, i)[0] for i in offsets]
        observed = loads(node.read(tree, 849))
        built = loads(inner["body"])
        print("displacements", offsets, "node", observed, "object", built)
        v.need(observed == [352] * 3 and built == [352 if rust == source else 176] * 3,
               "tree offsets")
        if rust == source:
            bad = bytearray(inner["body"])
            bad[307] ^= 1
            result = v.fixed_compare(bytes(bad), node.read(tree, 849), inner["rel"])
            v.need(result["non_relocation_difference_offsets"] == [307], "mutation")
            print("fixed byte mutation detected at +307")
    return diffs


if "--baseline" in sys.argv:
    v.need(measure(1, source) == [67, 68, 69, 70, 72, 73, 74, 270, 271, 272, 274,
                                 500, 501, 502, 503, 505, 506, 507], "one unit")
else:
    v.need(measure(2, source) == [], "two units")
    print("r2a layout control")
    control = source.replace(b"[u32; 1], [u64; 4]", b"[u8; 20], [u64; 2]")
    v.need(measure(2, control) == [307, 308, 673, 674, 731, 732], "layout control")
