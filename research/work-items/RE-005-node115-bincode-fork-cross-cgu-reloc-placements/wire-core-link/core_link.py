"""Follow both wire reader panic calls into the installed rust-core archive."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wire-locations"))
from replay_locations import c, w, compile_pair, section, original

EXTRA = {
    ".opt": (0x1680c10, 25), ".sub": (0x1681e40, 25),
    ".panic": (0x1680e60, 18), ".panicfmt": (0x1680e80, 44),
}
# Call VA, target GOT slot, destination verified via RELATIVE.
EDGES = [
    (0x2cd7f99, 0x64df830, 0x1680c10),
    (0x2cd7fa6, 0x64df848, 0x1681e40),
    (0x1680c23, 0x64df730, 0x1680e60),
    (0x1681e53, 0x64df6b8, 0x1680e80),
    (0x1680e6c, 0x64df6b8, 0x1680e80),
]


def link(out, core, std, base):
    layout = (w.HERE / "wire.ld").read_text().replace("Lanon.*.2)", "Lanon.*.3)")
    layout = layout.replace(" .tf ", """ .paths 0x434850 : { wire.o(.rodata.str1.1) }
 .msg 0x46e992 : { *(.rodata..Lanon.*.130) }
 .fmt 0x46eb80 : { *(.rodata..Lanon.*.159) }
 .tf """).replace(" .plain ", """ .opt 0x1680c10 : { *(.text.*6option13unwrap_failed) }
 .panic 0x1680e60 : { *(.text.*9panicking5panic) }
 .panicfmt 0x1680e80 : { *(.text.*9panicking9panic_fmt) }
 .sub 0x1681e40 : { *(.text.*panic_const_sub_overflow) }
 .plain """).replace("0x64e6c38", hex(base))
    (out / "map.ld").write_text(layout)
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections", "--no-relax",
                    "--exclude-libs=ALL", "--allow-multiple-definition", "-T", "map.ld", "-o", "graph",
                    "word.o", "wire.o", core, std], check=True, cwd=out)
    return (out / "graph").read_bytes()


def slot(image, va):
    call = original(image, va, 6)
    assert call[:2] == b"\xff\x15"
    return va + 6 + int.from_bytes(call[2:], "little", signed=True)


def check(target, ends, rel, graph, base, expected):
    print("GOT", hex(base), c.sha(graph))
    rows = c.rows(graph, base, base + 56)
    exact = []
    for va, wanted, dest in EDGES:
        got = slot(graph, va)
        assert slot(target, va) == wanted and rows[got] == rel[wanted] == (8, dest)
        print("call", hex(va), hex(got), hex(wanted), "RELATIVE", hex(dest))
        if got == wanted:
            exact.append(va)
        assert rows.get(got + 8) != (8, dest)
    assert exact == expected
    for name, addr, size, site in [(".msg", 0x46e992, 43, 0x1680c17), (".fmt", 0x46eb80, 33, 0x1681e47)]:
        a, data = section(graph, name)
        assert a == addr and len(data) == size and data == original(target, a, size)
        lea = original(graph, site, 7)
        assert lea == original(target, site, 7) and site+7+int.from_bytes(lea[3:], "little", signed=True) == a
        assert original(target, a+1, size) != data
        print(name, hex(a), data.hex())
    total = equal = 0
    md = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
    for name, (a, n) in (w.RANGES | EXTRA).items():
        start, code = section(graph, name)
        assert start == a and len(code) == n and ends[a] == a+n
        want = original(target, a, n)
        diff = [i for i in range(n) if code[i] != want[i]]
        allowed = set()
        for ins in md.disasm(want, a):
            if ins.mnemonic == "call" and ins.bytes[:2] == b"\xff\x15":
                off = ins.address - a
                allowed.update(range(off+2, off+6))
                if ins.address != 0x1680ea6:
                    assert rows[slot(graph, ins.address)] == rel[slot(target, ins.address)]
        assert set(diff) <= allowed
        total += n
        equal += n - len(diff)
        print(name, hex(a), n, code.hex(), want.hex(), diff)
    print("raw", equal, total, "exact core edges", list(map(hex, exact)))
    assert total == 2407
    last = slot(graph, 0x1680ea6)
    assert rows[last][0] & 0xffffffff == 6 and rel[0x64e1f30] == (8, 0x5c826c0)
    assert slot(target, 0x1680ea6) == 0x64e1f30
    if base == 0x64e1f00:
        assert last == 0x64e1f30 and section(graph, ".panicfmt")[1] == original(target, 0x1680e80, 44)
    print("boundary", hex(slot(graph, 0x1680ea6)), hex(slot(target, 0x1680ea6)), rel[0x64e1f30])


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    rel = c.rows(target, 0x64df000, 0x64e8000)
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"], ["readelf", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    lib = Path(subprocess.check_output(c.RUST + ["--print", "target-libdir"], text=True).strip())
    core, = sorted(lib.glob("libcore-*.rlib"))
    std, = sorted(lib.glob("libstd-*.so"))
    for path in (core, std):
        print(path.name, c.sha(path.read_bytes()))
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        layouts = [(0x64e6c38, []), (0x64df820, [0x2cd7f99]), (0x64df830, [0x2cd7fa6]),
                   (0x64df710, [0x1680c23]), (0x64df690, [0x1681e53, 0x1680e6c]),
                   (0x64e1f00, [])]
        first = {}
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            compile_pair(out)
            for base, expected in layouts:
                graph = link(out, core, std, base)
                if i == 0:
                    first[base] = c.sha(graph)
                    check(target, ends, rel, graph, base, expected)
                    records = subprocess.check_output(["readelf", "-Wr", "graph"], cwd=out, text=True)
                    print(records.strip())
                    assert "rust_begin_unwind" in records
                assert first[base] == c.sha(graph)
        print("two identical builds per layout, shifted slots and strings rejected")


if __name__ == "__main__":
    main()
