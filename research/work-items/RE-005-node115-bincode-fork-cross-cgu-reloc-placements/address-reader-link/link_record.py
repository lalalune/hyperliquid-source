"""Record with direct scalar calls and indirect varint calls in one PIE."""
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "u64-reader-links"))
from replay import c, section, original

PAIR = HERE.parents[1] / "RE-005-node115-serialization-addr20-u64-decode/harness/pair.rs"
SCALAR = HERE.parent / "u64-reader-links/scalar.rs"


def build(out):
    c.compile_object(out)
    for src, mode, name in [(SCALAR, "pic", "scalar"), (PAIR, "pie", "pair")]:
        subprocess.run(c.FLAGS + ["--crate-name=pair", "--extern", "bincode_fork=libbincode_fork.rlib",
                       "-Crelocation-model=" + mode, "--emit=obj", src, "-o", name + ".o"],
                       check=True, cwd=out)
    return tuple((out / f).read_bytes() for f in ("scalar.o", "pair.o"))


def link(out, *objects):
    subprocess.run([c.LLD, "-flavor", "gnu", "-pie", "-e", "0", "--gc-sections", "--no-relax",
                    "--allow-multiple-definition", "-T", HERE / "record.ld", "-o", "probe",
                    *objects], check=True, cwd=out)
    return (out / "probe").read_bytes()


def compare(target, ends, image, objects, ranges, calls):
    md = c.capstone.Cs(c.capstone.CS_ARCH_X86, c.capstone.CS_MODE_64)
    md.detail = True
    seen = {}
    total = raw = equal = 0
    for name, (addr, length) in ranges.items():
        a, data = section(image, name)
        assert a == addr and ends[a] == a + length and len(data) == length
        want = original(target, a, length)
        before, = [c.part(obj, s) for obj in objects for s in c.sections(obj)
                   if s["name"].startswith(".text.") and s["size"] == length
                   and (length != 14 or obj == objects[0])]
        diff = [i for i in range(length) if want[i] != data[i]]
        prior = [i for i in range(length) if want[i] != before[i]]
        print(name, hex(a), length, "target", want.hex(), "object", before.hex(), prior)
        print("linked", data.hex(), diff)
        assert diff == ([283, 284, 307, 308] if name == ".slow" else [])
        total += length
        raw += length - len(prior)
        equal += length - len(diff)
        ins = list(md.disasm(data, a))
        assert sum(i.size for i in ins) == length
        for i in ins:
            if i.mnemonic != "call":
                continue
            op, = i.operands
            if op.type == c.capstone.CS_OP_IMM:
                dest = op.imm
                assert dest in {start for start, _ in ranges.values()}
            else:
                assert op.mem.base == c.capstone.x86.X86_REG_RIP
                dest = i.address + i.size + op.mem.disp
            seen[i.address] = dest
            print(hex(i.address), i.bytes.hex(), hex(dest))
    assert seen == calls
    print("object", raw, "linked", equal, "total", total, "calls", len(seen))
    for name, size in [(".tf", 16), (".ts", 16), (".got", 16)]:
        a, data = section(image, name)
        assert len(data) == size and original(target, a, size) == data
        print(name, hex(a), data.hex())
    got = c.rows(image, 0x64e6c38, 0x64e6c48)
    assert got == c.rows(target, 0x64e6c38, 0x64e6c48) == {
        0x64e6c38: (8, 0x58225c0), 0x64e6c40: (8, 0x5822700)}
    assert c.rows(target, 0x64e7f78, 0x64e7f80) == {0x64e7f78: (8, 0x5822700)}
    print("RELATIVE", got)



def main():
    if not __debug__:
        raise SystemExit("assertions required")
    target = (c.ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert c.sha(target) == c.SHA
    print(c.SHA, sys.version.split()[0], c.capstone.__version__)
    for cmd in [c.RUST + ["-Vv"], [c.LLD, "-flavor", "gnu", "--version"]]:
        print(subprocess.check_output(cmd, text=True).strip())
    ends = {r["start"]: r["end"] for r in c.fde_extents(target)[1]}
    with tempfile.TemporaryDirectory(dir=c.ROOT / "work") as tmp:
        for i in range(2):
            out = Path(tmp) / str(i)
            out.mkdir()
            objects = build(out)
            image = link(out, "scalar.o", "pair.o")
            hashes = [c.sha(x) for x in (*objects, image)]
            print(i, hashes)
            if i == 0:
                first = hashes
            assert hashes == first
        compare(target, ends, image, objects, {
            ".record": (0x29356c0, 228), ".address": (0x2cd7d20, 102),
            ".fast": (0x2cd7ac0, 229), ".slow": (0x58225c0, 316), ".err": (0x5822700, 14)},
            {0x29356d3: 0x2cd7d20, 0x293570a: 0x2cd7ac0, 0x2cd7b6a: 0x64e6c38,
             0x2cd7b82: 0x64e6c40, 0x2cd7b9a: 0x64e6c40, 0x58226d9: 0x64e6c40,
             0x58226f1: 0x64e6c40})
        wrong = link(out, "pair.o", "scalar.o")
        assert section(wrong, ".record") == section(image, ".record")
        print("reversed input order fast length", len(section(wrong, ".fast")[1]))
        assert len(section(wrong, ".fast")[1]) == 226
        a, data = section(image, ".record")
        for offset in [20, 75]:
            damaged = bytearray(data)
            damaged[offset] ^= 1
            assert damaged != original(target, a, len(data))
            print("reject changed displacement", offset)
        subprocess.run(c.RUST + ["--edition=2021", "--test", "-O", "-Coverflow-checks=yes",
                       "--extern", "bincode_fork=libbincode_fork.rlib", HERE / "cuts.rs",
                       "-o", "cuts"], cwd=out, check=True)
        print(subprocess.check_output(["./cuts"], cwd=out, text=True).split("; finished in")[0].strip())


if __name__ == "__main__":
    main()
