"""Offline #115 TWAP heap body replay, from repository root."""
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
import subprocess as sp
import capstone
import re

src = Path(__file__).resolve().with_name("heap.rs")
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "heap.rs", sha256(src.read_bytes()).hexdigest(), capstone.__version__)


def run(*cmd):
    return sp.check_output(cmd, text=True)


print(run("rustc", "-Vv"), run("objdump", "--version").splitlines()[0])
section = next(x for x in run("readelf", "-WS", node).splitlines() if " .text " in x)
print(section)
assert "0000000001419300 1418300" in section
frames = run("readelf", "-wf", node).splitlines()
slots = run("readelf", "-Wr", node)
for slot, name in [(0x64dfb50, "memcmp@GLIBC_2.2.5 + 0"), (0x64e5c18, "43bbc60")]:
    row = next(x for x in slots.splitlines() if x.startswith(f"{slot:016x} "))
    assert row.endswith(name)
    print(row)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
spec = {"pop": (0x4ecae60, 1060), "push": (0x4ecb990, 446)}


def build(units):
    result = {}
    with TemporaryDirectory() as d:
        path = Path(d)
        archive = path / "libheap.rlib"
        run("rustc", "-O", "--crate-type=rlib", f"-Ccodegen-units={units}",
            src, "-o", archive)
        sp.run(["ar", "x", archive], cwd=d, check=True)
        for obj in sorted(path.glob("*.o")):
            for line in run("objdump", "-h", obj).splitlines():
                for key in spec:
                    if "BinaryHeap" not in line or key not in line:
                        continue
                    section = line.split()[1]
                    raw = path / key
                    run("objcopy", "-O", "binary", "-j", section, obj, raw)
                    rel = run("objdump", "-r", "-j", section, obj).splitlines()
                    rows = [r for r in rel if re.match("[0-9a-f]{16} ", r)]
                    assert key not in result
                    result[key] = raw.read_bytes(), rows
    assert result.keys() == spec.keys()
    return result


for key, (raw, _) in build(1).items():
    print("one unit", key, len(raw), sha256(raw).hexdigest())
a = build(16)
assert a == build(16)
print("two 16-unit builds identical in sections and relocations")
for key, (va, size) in spec.items():
    print(next(x for x in frames if f"pc={va:016x}..{va+size:016x}" in x))
    target = data[va-4096:va-4096+size]
    raw, rows = a[key]
    assert len(raw) == size and len(rows) == 2
    print(key, "raw", raw.hex(), sha256(raw).hexdigest())
    linked = bytearray(raw)
    for row in rows:
        print(row)
        off, kind, symbol = row.split()
        i = int(off, 16)
        assert kind == "R_X86_64_GOTPCREL" and symbol.endswith("-0x0000000000000004")
        assert raw[i-2:i+4] == bytes.fromhex("ff1500000000")
        if symbol.startswith("memcmp-"):
            slot = 0x64dfb50
        else:
            assert key == "push" and "RawVec" in symbol and "grow_one" in symbol
            slot = 0x64e5c18
        linked[i:i+4] = (slot-va-i-4).to_bytes(4, "little", signed=True)
    assert linked == target
    print(key, "target and placed", sha256(target).hexdigest(), size,
          "unplaced differences", sum(x != y for x, y in zip(raw, target)))
    end = va
    for ins in md.disasm(target, va):
        print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str.rstrip() or "-")
        end += ins.size
    assert end == va + size
    for i in range(size):
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != target
    print("single-byte controls rejected", size)

for key, base, stride, size, offsets in [
    ("pop", 0x5a15290, 0x490, 0x48d, [0x90, 0x34b, 0x364]),
    ("push", 0x5a13910, 0x660, 0x659, [0x642]),
]:
    for n in range(4):
        start = base + stride*n
        print(next(x for x in frames if f"pc={start:016x}..{start+size:016x}" in x))
        calls = [x for x in md.disasm(data[start-4096:start-4096+size], start)
                 if x.mnemonic == "call" and x.op_str == hex(spec[key][0])]
        assert [x.address-start for x in calls] == offsets
        for x in calls:
            print(hex(x.address), x.bytes.hex(), x.mnemonic, x.op_str)
