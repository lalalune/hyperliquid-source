"""Run from repository root with assertions enabled. Only new Rust is run."""
from hashlib import sha256
from pathlib import Path
import subprocess as sp
import re
import tempfile

NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-date-time-display/src")
assert __debug__ and sha256(NODE.read_bytes()).hexdigest() == SHA


def run(*args):
    return sp.check_output(args, text=True)


def compare(src, symbol, va, end, bindings, slots, tests):
    print("RE-001 #3906 Linux x86-64 node #115", SHA)
    print(run("rustc", "-Vv"), run("objdump", "--version").splitlines()[0])
    print(src, sha256(src.read_bytes()).hexdigest())
    frame = f"pc={va:016x}..{end:016x}"
    frames = run("readelf", "-wf", NODE)
    hit, = [line for line in frames.splitlines() if frame in line]
    print(hit)
    del frames
    dis = run("objdump", "-d", "-Mintel", "--start-address="+hex(va),
              "--stop-address="+hex(end), NODE)
    print(dis)
    target = bytes.fromhex("".join(re.findall(r"^ +[0-9a-f]+:\t([0-9a-f ]+)\t", dis, re.M)))
    assert len(target) == end-va
    rels = run("readelf", "-rW", NODE)
    for slot, dest in slots.items():
        line, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$", rels, re.M)
        print(line)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        obj = root/"one.o"
        for out in (obj, root/"two.o"):
            run("rustc", "--edition=2024", "--crate-type=lib", "-O", "--emit=obj", src, "-o", out)
        assert obj.read_bytes() == out.read_bytes()
        print("two identical objects", sha256(obj.read_bytes()).hexdigest())
        section = ".text."+symbol
        assert f"0000000000000000 {len(target):016x} T {symbol}" in run("nm", "-S", obj)

        def extract(name):
            run("objcopy", "-O", "binary", "-j", name, obj, root/"raw")
            return (root/"raw").read_bytes()

        raw = extract(section)
        print("ET_REL", raw.hex())
        print("source", sha256(raw).hexdigest(), "target", sha256(target).hexdigest())
        assert len(raw) == len(target)
        records = run("objdump", "-r", "-j", section, obj)
        print(records.replace(str(obj.resolve()), "one.o"))
        rows = re.findall(r"^([0-9a-f]+) +(R_X86_64_\w+) +(\S+)-0x0000000000000004$", records, re.M)
        assert len(rows) == len(bindings) == records.count("R_X86_64_")
        covered = set()
        for (offset, kind, name), (expected, dest, suffix) in zip(rows, bindings):
            pos = int(offset, 16)
            assert pos == expected and name.endswith(suffix)
            assert raw[pos:pos+4] == bytes(4)
            resolved = va+pos+4+int.from_bytes(target[pos:pos+4], "little", signed=True)
            assert resolved == dest
            print(hex(pos), kind, hex(resolved))
            if kind == "R_X86_64_PC32":
                data = extract(name)
                assert name.startswith(".rodata") and data
                assert data == NODE.read_bytes()[dest:dest+len(data)]
                print(len(data), data.hex())
            else:
                assert kind == "R_X86_64_GOTPCREL" and dest in slots
            covered.update(range(pos, pos+4))
        def matches(candidate):
            return len(candidate) == len(target) and all(
                a == b or i in covered for i, (a,b) in enumerate(zip(candidate,target)))
        assert matches(raw) and not matches(raw[:-1])
        for i in set(range(len(raw))) - covered:
            assert not matches(raw[:i]+bytes([raw[i]^1])+raw[i+1:])
        print("raw equal", sum(a==b for a,b in zip(raw,target)), "of", len(raw),
              "normalized only, rejected truncation and single-bit changes at",
              len(raw)-len(covered), "positions")
        run("rustc", "--edition=2024", "--crate-type=rlib", "-O", src, "--out-dir", root)
        run("rustc", "--edition=2024", "-O", tests, "--extern",
            f"{src.stem}={root}/lib{src.stem}.rlib", "-o", root/"test")
        print(run(root/"test").rstrip())


if __name__ == "__main__":
    num = "3num3impmNtB9_7Display3fmt"
    compare(SRC/"clock_writer.rs", "write_clock", 0x162a760, 0x162a996,
            [(0x1ae, 0x64e0270, num), (0x1ba, 0x46c7b8, ".2"),
             (0x1e0, 0x64e0270, num), (0x1ec, 0x46c7a4, ".0"),
             (0x20e, 0x64e0270, num), (0x21a, 0x46c7ae, ".1"),
             (0x22d, 0x64df6f0, "4core3fmt5write")],
            {0x64e0270: 0x1688a20, 0x64df6f0: 0x1680500},
            Path(__file__).with_name("check.rs"))
