"""Compare Rust routing with static instruction evaluation, without using model()."""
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
print(elf.mat.fde_rows(image, [elf.LOOKUP, elf.EQ_NOCASE]))
print("0x7c95c0", image.read(0x7c95c0, 3).hex())
print(sp.check_output(["objdump", "-d", "-w", "-Mintel", "--start-address=0x422e4d2",
                       "--stop-address=0x422e5b4", elf.BINARY], text=True).split(">:")[-1])
names = [b"", b".", b"..", b".rmp", b"..rmp", b"d/.rmp", b"x.RmP", b"x.rmp.",
         b"x.rmp\0", b"x.rm", b"\xff.rMp", b"x.rmp/z", b"a.txt.RMP"]
cases = list(elf.all_cases(len(names) * 2 + 512))
for i, c in enumerate(cases):
    c["valid"] = True
    if i < 2 * len(names):
        c.update(norm=names[i // 2], tag=0x109 - i % 2)


def route(machine, case):
    machine.eq_rows = []
    result = elf.run_case(machine, case)
    assert result["regs_ok"]
    calls = [row[0] for row in result["calls"]]
    assert calls.count("rmp_load") + calls.count("other_load") == 1
    return "Rmp" if "rmp_load" in calls else "Other"


machine = elf.EqTrace(image)
expected = [route(machine, c) for c in cases]
inputs = "".join(f"{c['tag'] & 255} {c['norm'].hex()}\n" for c in cases)
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=" + opt,
                packet / "probe.rs", "-o", exe], check=True)
        actual = sp.check_output([exe], input=inputs, text=True).splitlines()
        assert actual == expected
        print("opt", opt, "matches", len(actual), "Rmp", actual.count("Rmp"))
for i in range(2 * len(names)):
    print(i, inputs.splitlines()[i], expected[i], actual[i])
for va in (0x422e4fb, 0x422e53f, 0x422e558):
    mutant = elf.EqTrace(image, {va: image.code(va, 1)[0] ^ 1})
    bad = sum(route(mutant, c) != expected[i] for i, c in enumerate(cases[:26]))
    assert bad
    print(hex(va), "bit flip differences /26", bad)
