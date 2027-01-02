"""Verify the shutdown receiver and the shared last-reference destination."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy

root = Path(__file__).parent
prev = root.parent / "driver-callback-5ce8a90"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    prior = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h = prior["h"]
spawn = h["spawn"]
ctx = spawn["ctx"]
print(ctx["digest"], "callback replay", hashlib.sha256(log.getvalue().encode()).hexdigest())


def check(name, elf, base, end, offset, spec, routes):
    body = h["record"](base, end, "tokio-scheduler")
    rows = spawn["landing"](base, 0xca6ed8 + offset)
    for site, pad in routes:
        spawn["route"](rows, site, pad)
    for off, kind, _, dest in spec:
        h["edge"](base+off-(1 if kind == 4 else 2), dest)
    h["compare"](elf, ".text."+name, base, body, spec)
    raw = elf.get_section_by_name(".gcc_except_table."+name).data()
    target, _ = ctx["lsda"](base)
    print(name, "object LSDA", raw.hex(), "target", target.hex())
    if not (raw == target):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print(len(raw), "LSDA controls")


h["slot"](0x64e17e8, 0x5ce84d0)
elf = h["probe"](root, "receiver")
print("null plus 16 states x 2 counts x 3 failure selections")
check("close_receiver", elf, 0x5cf8750, 0x5cf880e, 0x72e4f8, [
    (140, 9, "finish", 0x64e17e8), (172, 9, "finish", 0x64e17e8),
    (180, 4, h["resume"], 0x63f0a50), (186, 9, h["panic"], 0x64df4c0)],
    [(0x5cf8794, 0x5cf87e6), (0x5cf87b5, 0x5cf87e6)])
spawn["sequence"](0x5cf8794, "call qword ptr [rcx + 0x10]")
spawn["sequence"](0x5cf87b5, "call qword ptr [rcx + 0x18]")
