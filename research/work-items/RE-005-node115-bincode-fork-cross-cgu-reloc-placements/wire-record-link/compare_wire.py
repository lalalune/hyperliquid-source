"""Compare two records through the shared nested readers. Static ELF inputs only."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "u64-reader-links"))
from replay import c, original, section

RANGES = {
    ".plain": (0x29357b0, 428), ".timed": (0x2935960, 375), ".fields": (0x2cd7830, 291),
    ".fast": (0x2cd7ac0, 229), ".address": (0x2cd7d20, 102), ".words": (0x2cd7d90, 540),
    ".slow": (0x58225c0, 316), ".err": (0x5822700, 14),
}
GAPS = {".words": [523, 524, 536, 537], ".slow": [283, 284, 307, 308]}


def build(out, std):
    c.compile_object(out)
    (out / "wire.rs").write_bytes((HERE / "wire.rs").read_bytes())
    for src, mode, name in [(HERE.parent / "u64-reader-links/scalar.rs", "pic", "word"),
                            ("wire.rs", "pie", "wire")]:
        subprocess.run(c.FLAGS + ["--crate-name=wire", "--extern", "bincode_fork=libbincode_fork.rlib",
                       "-Crelocation-model=" + mode, "--emit=obj", src, "-o", name + ".o"],
                       check=True, cwd=out)
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections", "--no-relax",
                    "--allow-multiple-definition", "-T", HERE / "wire.ld", "-o", "graph",
                    "word.o", "wire.o", std], check=True, cwd=out)
    return [(out / f).read_bytes() for f in ("word.o", "wire.o", "graph")]


def measure(target, ends, word, wire, graph):
    md = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
    md.detail = True
    total = raw = equal = direct = indirect = 0
    unresolved = {}
    starts = {start for start, _ in RANGES.values()}
    for name, (start, n) in RANGES.items():
        a, code = section(graph, name)
        assert a == start and len(code) == n and ends[a] == a + n
        want = original(target, a, n)
        obj = word if name in (".fast", ".slow", ".err") else wire
        before, = [c.part(obj, s) for s in c.sections(obj)
                   if s["name"].startswith(".text.") and s["size"] == n]
        diff = [i for i in range(n) if code[i] != want[i]]
        prior = [i for i in range(n) if before[i] != want[i]]
        print(name, hex(a), n, "target", want.hex(), "object", before.hex(), prior)
        print("linked", code.hex(), diff)
        assert diff == GAPS.get(name, [])
        raw += n - len(prior)
        total += n
        equal += n - len(diff)
        ins = list(md.disasm(code, a))
        assert sum(i.size for i in ins) == n
        for i in ins:
            if i.mnemonic != "call":
                continue
            op, = i.operands
            off = i.address - a
            if op.type == c.capstone.CS_OP_IMM:
                assert op.imm in starts and i.bytes == want[off:off+i.size]
                print(hex(i.address), i.bytes.hex(), "direct", hex(op.imm))
                direct += 1
            else:
                assert op.mem.base == c.capstone.x86.X86_REG_RIP
                slot = i.address + i.size + op.mem.disp
                expected = i.address + i.size + int.from_bytes(want[off+2:off+6], "little", signed=True)
                print(hex(i.address), i.bytes.hex(), "slot", hex(slot), "target", hex(expected))
                if slot != expected:
                    unresolved[i.address] = slot, expected
                indirect += 1
    print("unlinked", raw, "linked", equal, "total", total, "calls", direct, indirect)
    assert (direct, indirect) == (11, 7)
    assert unresolved == {0x2cd7f99: (0x64e6c48, 0x64df830), 0x2cd7fa6: (0x64e6c50, 0x64df848),
                          0x58226d9: (0x64e6c40, 0x64e7f78), 0x58226f1: (0x64e6c40, 0x64e7f78)}
    for name in (".tf", ".ts", ".got", ".unwrap", ".refund"):
        a, data = section(graph, name)
        want = original(target, a, len(data))
        print(name, hex(a), data.hex(), "target", want.hex())
        if name in (".unwrap", ".refund"):
            assert len(data) == 24 and data != want
            print("path relocations", c.rows(graph, a, a+8), c.rows(target, a, a+8))
        else:
            assert data == want
    for slot, dest in [(0x64e6c38, 0x58225c0), (0x64e6c40, 0x5822700),
                       (0x64e7f78, 0x5822700), (0x64df830, 0x1680c10), (0x64df848, 0x1681e40)]:
        assert c.rows(target, slot, slot+8) == {slot: (8, dest)}
        if slot in (0x64e6c38, 0x64e6c40):
            assert c.rows(graph, slot, slot+8) == {slot: (8, dest)}
        print("target RELATIVE", hex(slot), hex(dest))
    for name, off in [(".plain", 96), (".timed", 108), (".fields", 71), (".words", 95)]:
        a, data = section(graph, name)
        bad = bytearray(data)
        bad[off] ^= 1
        assert [i for i, b in enumerate(original(target, a, len(data))) if bad[i] != b] == [off] + GAPS.get(name, [])
        print("corruption detected", name, off)


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"], ["readelf", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    lib = Path(subprocess.check_output(c.RUST + ["--print", "target-libdir"], text=True).strip())
    std, = lib.glob("libstd-*.so")
    print(std.name, c.sha(std.read_bytes()))
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            inputs = build(out, std)
            hashes = [c.sha(x) for x in inputs]
            print(i, hashes)
            if i == 0:
                first = hashes
            assert hashes == first
        measure(target, ends, *inputs)
        rel = subprocess.check_output(["readelf", "-Wr", "graph"], cwd=out, text=True)
        print(rel.strip())
        assert "unwrap_failed" in rel and "panic_const_sub_overflow" in rel
        subprocess.run(c.RUST + ["--edition=2021", "--test", "-O", "-Coverflow-checks=yes",
                       "--extern", "bincode_fork=libbincode_fork.rlib", HERE / "cuts.rs",
                       "-o", "cuts"], cwd=out, check=True)
        print(subprocess.check_output(["./cuts"], cwd=out, text=True).split("; finished in")[0].strip())


if __name__ == "__main__":
    main()
