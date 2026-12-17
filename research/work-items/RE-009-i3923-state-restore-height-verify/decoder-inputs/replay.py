from pathlib import Path
import hashlib
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, "tools")
import re16_path_loader115 as elf

packet = Path(__file__).resolve().parent
data = elf.BINARY.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, sys.version.split()[0], sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
image = elf.mat.Image(data)
print(elf.mat.fde_rows(image, [elf.LOOKUP]))
for slot in (0x64e09b8, 0x64e09c0, 0x64df4a0):
    print(hex(slot), hex(image.relative[slot]))
print(sp.check_output(["objdump", "-d", "-w", "-Mintel", "--start-address=0x422e565",
                       "--stop-address=0x422e6f0", elf.BINARY], text=True).split(">:")[-1])
cases = list(elf.all_cases(14))
pointer = 0x12340000
for i, c in enumerate(cases):
    n = [None, 0, 1, 31, 32, 33, 4096][i % 7]
    c.update(valid=True, path=b"state", tag=9, norm=b"x.rmp" if i < 7 else b"x.bin",
             cap=5, w=[elf.MIN64 if n is None else n, pointer, n or 0])


def record(machine, c):
    machine.eq_rows = []
    got = elf.run_case(machine, c)
    assert got["regs_ok"]
    rows = [r for r in got["calls"] if r[0] in ("other_decode", "rmp_decode")]
    if not rows:
        assert any(r[0] in ("other_err", "rmp_err") for r in got["calls"])
        return "skip"
    row, = rows
    if row[0] == "rmp_decode":
        p, n, q, m, a, b, d = row[-1]
        result = f"rmp {n} {m} {a} {b} {d} {row[-2]}"
    else:
        p, n, a, b, q, m = row[-1]
        result = f"other {n} {a} {b} {m}"
    assert p == q == pointer
    return result


machine = elf.EqTrace(image)
expected = [record(machine, c) for c in cases]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=" + opt,
                packet / "probe.rs", "-o", exe], check=True)
        actual = sp.check_output([exe], text=True).splitlines()
        assert actual == expected, (actual, expected)
        print("opt", opt, "matches", len(actual))
for i, c in enumerate(cases):
    print(c["norm"].decode(), c["w"], expected[i], "|", actual[i])
for va in (0x422e58b, 0x422e5c4, 0x422e696, 0x422e69c):
    mutant = elf.EqTrace(image, {va: image.code(va, 1)[0] ^ 1})
    bad = sum(record(mutant, c) != expected[i] for i, c in enumerate(cases))
    assert bad
    print(hex(va), "bit flip differences /14", bad)
