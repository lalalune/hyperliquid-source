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
import struct

rmp, other = elf.RMP_DECODE_ERR, elf.OTHER_DECODE_ERR
for start, (_, end) in elf.mat.fde_rows(image, [rmp, other, 0x4232720, 0x42327b0]).items():
    print("FDE", hex(start), hex(end))
    print(sp.check_output(["objdump", "-d", "-w", "-Mintel", f"--start-address={start}",
                           f"--stop-address={end}", elf.BINARY], text=True).split(">:")[-1])
for at in (0x7c780c, 0x7c7bac):
    raw = image.read(at, 28)
    print(hex(at), raw.hex(), *[hex(at+i) for i in struct.unpack("<7i", raw)])
for at in (0x64e0a40, 0x64e01a8, 0x64df4a0):
    print(hex(at), hex(image.word(at)))
for at in (0x438861, 0x434554):
    print(hex(at), image.read(at, image.read(at,1)[0]+7))


def observe(m, row, cleanup=False):
    kind, a, b, c = row
    m.reset()
    events = []
    m.add_region(8192, 40, struct.pack("<4Q", a,b,c,42))
    m.regs[7], m.regs[6] = 4096, 8192

    def render(cpu):
        fmt, args = cpu.regs[7], cpu.regs[6]
        path, display, arg, detail = [cpu.load(args+8*i,8) for i in range(4)]
        assert path == 4096 and display == 0x41d5360
        if detail == 0x5c3ee30:
            assert arg == 8192
            text = "rmp-detail"
        else:
            assert detail == 0x5c54b60 and cpu.load(arg,8) == 8192
            text = "other-detail"
        n = cpu.load(fmt,1)
        assert image.read(fmt+n+1,6) == b"\xc0\x02: \xc0\0"
        events.append(image.read(fmt+1,n).decode()+"checkpoint: "+text)
        elf.clobber(cpu,55)

    def nested(cpu):
        assert cpu.regs[7] == 8200
        events.append("nested")
        elf.clobber(cpu,0)

    def free(cpu):
        assert cpu.regs[2] == 0
        events.append(f"free {cpu.regs[7]} {cpu.regs[6]}")
        elf.clobber(cpu,0)

    m.stubs = {0x43034f0:render, 0x4232440:nested, 0x635de30:free}
    if cleanup:
        m.add_region(4096, 8, struct.pack("<Q",8192))
        m.regs[7] = 8192 if kind == "rmp" else 4096
        m.run(0x4232720 if kind == "rmp" else 0x42327b0, limit=100)
        return events
    m.run(rmp if kind == "rmp" else other, limit=100)
    return "|".join(events+[str(m.regs[0])])


rows = [("rmp", tag, n, 1234) for tag in [*range(9), 255, 256, 261] for n in (0,17)]
rows += [("other", tag, 5678, n) for tag in [0,1,2,257,2**64-1] for n in (0,17)]
inputs = [" ".join(map(str, row)) for row in rows]
machine = elf.mat.TraceMachine(image)
expected = [observe(machine, row) for row in rows]
for row, target in zip(rows, expected):
    events = observe(machine, row, cleanup=True)
    assert events == target.split("|")[1:-1]
    print("cleanup helper", row, events)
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
for va, bit in [(0x422eb03,2), (0x422eb2e,1), (0x422ec3e,1), (0x422ec67,1)]:
    mutant = elf.mat.TraceMachine(image, {va:image.code(va,1)[0]^bit})
    delta = sum(observe(mutant, row)!=value for row,value in zip(rows,expected))
    assert delta
    print(hex(va), "bit flip differences", delta)
