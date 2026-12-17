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
for start, bounds in elf.mat.fde_rows(image, [elf.LOOKUP, elf.RMP_DECODE, elf.OTHER_DECODE,
                                               elf.RMP_DECODE_ERR, elf.OTHER_DECODE_ERR]).items():
    print("FDE", *map(hex, bounds))
print(sp.check_output(["objdump", "-d", "-w", "-Mintel", "--start-address=0x422e5dc",
                       "--stop-address=0x422e6f0", elf.BINARY], text=True).split(">:")[-1])
cases, inputs = [], []
stream = iter(elf.all_cases(300))
for name, statuses in [("rmp", [0xfe00 + n for n in range(256)] + [9]),
                       ("other", [0, 1, 2, 257, 2**32+1, 2**63, 2**64-1])]:
    for status in statuses:
        c = next(stream)
        words = [status, *c["rd"][1:]]
        c.update(path=b"state", valid=True, tag=9, norm=b"x."+name.encode(), cap=5,
                 rd=words, dec=words[:2], w=[status % 2, 0x12340000, 0])
        cases.append(c)
        inputs.append(" ".join(map(str, [name, *words])))


def observe(m, c):
    m.eq_rows = []
    got = elf.run_case(m, c)
    assert got["regs_ok"]
    flag, value = got["ret"]
    for name, _, error in (row for row in got["calls"] if row[0].endswith("_decode_error")):
        assert value == c["err"][4 if name.startswith("rmp") else 3]
        return " ".join(map(str, [flag, *(error if isinstance(error, tuple) else [error])]))
    return f"{flag} {value}"


machine = elf.EqTrace(image)
expected = [observe(machine, c) for c in cases]
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = Path(tmp) / "probe"
        sp.run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=" + opt,
                packet / "probe.rs", "-o", exe], check=True)
        actual = sp.check_output([exe], input="\n".join(inputs), text=True).splitlines()
        assert actual == expected, next((r for r in zip(inputs, actual, expected) if r[1]!=r[2]), None)
        print("opt", opt, "matches", len(actual))
for row in zip(inputs, expected, actual):
    print(*row, sep=" | ")
for va, mask in [(0x422e6b3, 1), (0x422e639, 1), (0x422e6ba, 8), (0x422e6d1, 16)]:
    mutant = elf.EqTrace(image, {va: image.code(va, 1)[0] ^ mask})
    delta = sum(observe(mutant, c) != row for c, row in zip(cases, expected))
    assert delta
    print(hex(va), "bit flip differences", delta)
