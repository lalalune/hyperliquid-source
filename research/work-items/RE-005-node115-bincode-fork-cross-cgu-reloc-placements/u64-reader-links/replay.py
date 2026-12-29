"""Two LLD placements of the same unmodified Rust object."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "upper-reader-link"))
import compare as c


def section(image, name):
    s, = [s for s in c.sections(image) if s["name"] == name]
    return s["address"], c.part(image, s)


def original(image, addr, size):
    s, = [s for s in c.sections(image) if s["type"] != 8 and
          s["address"] <= addr and addr + size <= s["address"] + s["size"]]
    i = s["offset"] + addr - s["address"]
    return image[i:i+size]


def main():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    layout = (HERE / "reader.ld").read_text(encoding="utf-8")
    isolated = layout.replace("KEEP(*(.text.*2deyNt*))", "*(.text.*2deyNt*)").replace(
        "0x64e6c38", "0x64e7f78")
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            c.compile_object(out)
            mixed = c.link(out, layout)
            rev = c.rows(mixed, 0x64e6c38, 0x64e6c48)
            print("mixed caller", [(hex(k), hex(v)) for k, (_, v) in rev.items()])
            assert rev == {0x64e6c38: (8, 0x5822700), 0x64e6c40: (8, 0x58225c0)}
            subprocess.run(c.FLAGS + ["--emit=obj", "--extern", "bincode_fork=libbincode_fork.rlib",
                           HERE / "scalar.rs", "-o", "a.o"], cwd=out, check=True)
            obj = (out / "a.o").read_bytes()
            pair, slow = [c.link(out, script) for script in (layout, isolated)]
            print(i, *(c.sha(b) for b in (obj, pair, slow)))
            if i == 0:
                first = obj, pair, slow
            else:
                assert first == (obj, pair, slow)
        c.check(target, ends, obj, slow, (".slow", ".err"), (".ts",), isolated)
        slots = c.rows(pair, 0x64e6c38, 0x64e6c48)
        assert slots == c.rows(target, 0x64e6c38, 0x64e6c48) == {
            0x64e6c38: (8, 0x58225c0), 0x64e6c40: (8, 0x5822700)}
        print("pair RELATIVE", [(hex(k), hex(v)) for k, (_, v) in slots.items()])
        md = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
        md.detail = True
        for name, size in [(".fast", 229), (".slow", 316), (".err", 14),
                           (".tf", 16), (".ts", 16), (".got", 16)]:
            a, data = section(pair, name)
            assert len(data) == size
            want = original(target, a, size)
            diff = [i for i in range(size) if data[i] != want[i]]
            print(name, hex(a), "target", want.hex(), "pair differences", diff)
            if name == ".slow":
                print("pair slow", data.hex())
                assert diff == [283, 284, 307, 308]
            else:
                assert not diff
            if name in (".fast", ".slow", ".err"):
                assert ends[a] == a + size
                for label, b in [("pair", data), ("target", want)]:
                    calls = []
                    for ins in md.disasm(b, a):
                        if ins.mnemonic == "call":
                            slot = ins.address + ins.size + ins.operands[0].mem.disp
                            calls.append(hex(slot))
                            print(label, hex(ins.address), b[ins.address-a-10:ins.address-a+6].hex(), hex(slot))
                    print(label, calls)
        before, = [c.part(obj, s) for s in c.sections(obj)
                   if s["name"].startswith(".text.") and "2deyNt" in s["name"]]
        fast = section(pair, ".fast")[1]
        assert len(before) == len(fast)
        print("fast object", before.hex(), "differences",
              [i for i in range(len(before)) if before[i] != fast[i]])
        shifted = c.link(out, layout.replace("0x64e6c38", "0x64e6c40"))
        changed = [i for i, (x, y) in enumerate(zip(fast, section(shifted, ".fast")[1])) if x != y]
        print("shifted GOT fast differences", changed)
        assert changed == [172, 196, 220]
        subprocess.run(c.RUST + ["--edition=2021", "--test", "-O", "-Coverflow-checks=yes",
                       "--extern", "bincode_fork=libbincode_fork.rlib", HERE / "markers.rs",
                       "-o", "tests"], cwd=out, check=True)
        log = subprocess.check_output(["./tests"], cwd=out, text=True)
        print(log.split("; finished in")[0].strip())


if __name__ == "__main__":
    main()
