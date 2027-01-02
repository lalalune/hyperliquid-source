"""Follow both +152 release sites through the nested callback finalizer."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy

root = Path(__file__).parent
prev = root.parent / "driver-owner-5ce8b70"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    owner = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h = owner["h"]
spawn = h["spawn"]
print(spawn["ctx"]["digest"], "driver replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
for site in (0x5ce8bb5, 0x5ce8d01):
    h["edge"](site, 0x64ecb90)
h["slot"](0x64ecb90, 0x5ce8a90)
h["slot"](0x64e17e8, 0x5ce84d0)
h["slot"](0x64df4a0, 0x635de30)
elf = h["probe"](root, "callback")
print("16 states x 4 failure selections x 4 count pairs")
a, b = 0x5ce8a90, 0x5ce84d0
notify = h["record"](a, 0x5ce8b64, "tokio-driver")
dispose = h["record"](b, 0x5ce8551, "w4-thinlto-rust-alloc")
rows = spawn["landing"](a, 0x13d3194)
spawn["route"](rows, a+0x4a, a+0x91)
spawn["route"](rows, a+0x57, a+0xac)
if not ([(p, action) for lo, hi, p, action in rows if lo <= a+0x9e < hi] == [(a+0xa6, 1)]):
    raise AssertionError()
spawn["sequence"](a+0x4a, "call qword ptr [rax + 0x10]")
for off in (0x19, 0x2a):
    spawn["sequence"](b+off, "call qword ptr [rax + 0x18]")
inner = h["stage"]["table"](b, 0x13d3064-0xca6ed8)
if not (inner[4:8] == bytes([0x19, 0x14, 0x59, 0])):
    raise AssertionError()
outer, _ = spawn["ctx"]["lsda"](a)
for name, va, body, table, spec in [
    ("notify", a, notify, outer, [
        (0x59, 9, "finish", 0x64e17e8), (0x81, 9, "release", 0x64df4a0),
        (0xa0, 9, "finish", 0x64e17e8), (0xa8, 9, h["panic"], 0x64df4c0),
        (0xc8, 9, "release", 0x64df4a0), (0xd0, 4, h["resume"], 0x63f0a50)]),
    ("dispose", b, dispose, inner, [
        (0x4d, 9, "release", 0x64df4a0), (0x75, 9, "release", 0x64df4a0),
        (0x7d, 4, h["resume"], 0x63f0a50)])]:
    for offset, kind, _, dest in spec:
        h["edge"](va+offset-(1 if kind == 4 else 2), dest)
    h["compare"](elf, ".text."+name, va, body, spec)
    data = elf.get_section_by_name(".gcc_except_table."+name).data()
    print(name, "object LSDA", data.hex(), "target", table.hex())
    if not (data == table):
        raise AssertionError()
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        if not (bad != table):
            raise AssertionError()
    print(len(data), "LSDA controls")
