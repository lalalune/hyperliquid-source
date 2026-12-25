"""RE-005. Link the wire reader to the toolchain panic runtime, offline."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wire-core-link"))
from core_link import c, w, compile_pair, section, original, slot, EDGES, EXTRA

STD = {".begin": (0x5c826c0, 29), ".shortbt": (0x5c78380, 9)}
CALLS = EDGES + [(0x1680ea6, 0x64e1f30, 0x5c826c0), (0x5c826d7, 0x64ec5d8, 0x5c78380)]


def inputs():
    lib = Path(subprocess.check_output(c.RUST + ["--print", "target-libdir"], text=True).strip())
    core, = lib.glob("libcore-*.rlib")
    std, = lib.glob("libstd-*.rlib")
    system = Path("/lib/x86_64-linux-gnu")
    return [core, std, system / "libc.so.6", system / "libgcc_s.so.1"]


def build(out):
    compile_pair(out)
    subprocess.run(c.RUST + ["--crate-type", "staticlib", "--crate-name", "support",
                   "-", "-o", "support.a"], input=b"\n", cwd=out, check=True)


def link(out, base, layout):
    core, std, libc, gcc = inputs()
    (out / "layout.ld").write_text(layout.replace("0x64e1f00", hex(base)))
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections", "--no-relax",
                    "--exclude-libs=ALL", "--allow-multiple-definition", "-T", "layout.ld",
                    "-o", "graph", "word.o", "wire.o", core, std, "support.a", libc, gcc],
                   cwd=out, check=True)
    return (out / "graph").read_bytes()


def inspect(target, ends, graph, exact):
    a, got = section(graph, ".got")
    rows = c.rows(graph, a, a + len(got))
    rel = c.rows(target, 0x64df000, 0x64ed000)
    print("graph", c.sha(graph), "GOT", hex(a))
    matched = []
    for site, wanted, dest in CALLS:
        linked = slot(graph, site)
        assert slot(target, site) == wanted and rows[linked] == rel[wanted] == (8, dest)
        assert rows.get(linked+8) != (8, dest)
        if linked == wanted:
            matched.append(site)
        print("call linked-slot target-slot RELATIVE", *map(hex, (site, linked, wanted, dest)))
    assert matched == [exact]
    total = equal = 0
    md = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
    for name, (start, n) in (w.RANGES | EXTRA | STD).items():
        va, code = section(graph, name)
        want = original(target, start, n)
        assert va == start and ends[start] == start+n and len(code) == n
        diff = [i for i in range(n) if code[i] != want[i]]
        fields = set()
        for ins in md.disasm(want, start):
            if ins.bytes[:2] == b"\xff\x15" and ins.mnemonic == "call":
                off = ins.address-start
                fields.update(range(off+2, off+6))
                assert rows[slot(graph, ins.address)] == rel[slot(target, ins.address)]
        assert set(diff) <= fields
        if start <= exact < start+n:
            assert not diff
        print(name, hex(start), n, code.hex(), want.hex(), diff)
        total += n
        equal += n-len(diff)
    assert total == 2445
    print("raw", equal, total)
    for image in (target, graph):
        call = original(image, 0x5c78384, 5)
        assert call[0] == 232 and 0x5c78389 + int.from_bytes(call[1:], "little", signed=True) == 0x5c812d0
    va, body = section(graph, ".handler")
    assert va == 0x5c812d0
    print("handler boundary", hex(va), "linked", len(body), "target", ends[va]-va)


def setup():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print("RE-005", c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    for path in inputs():
        print(path.name, c.sha(path.read_bytes()))
    return target, {r["start"]: r["end"] for r in c.fde_extents(target)[1]}


def main():
    target, ends = setup()
    first = {}
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            build(out)
            for base, site in [(0x64e1de0, 0x1680ea6), (0x64ec2f8, 0x5c826d7)]:
                graph = link(out, base, (HERE / "std.ld").read_text())
                if not i:
                    inspect(target, ends, graph, site)
                    first[base] = c.sha(graph)
                assert first[base] == c.sha(graph)
    print("identical repeat links, adjacent slot controls passed")


if __name__ == "__main__":
    main()
