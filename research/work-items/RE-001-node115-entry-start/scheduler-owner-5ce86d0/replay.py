"""Compare launch scheduler destruction and its out-of-line cleanup."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy

root = Path(__file__).parent
prev = root.parent / "scheduler-hooks-5ce8130"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    h = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
ctx = h["stage"]["ctx"]
print(ctx["digest"], "pair replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
elf = h["probe"](root, "owner")
print("6 exits x 4 layouts passed")


def local(prefix):
    name, = [s.name for s in elf.iter_sections() if s.name.startswith(".text._ZN5owner"+prefix)]
    return name


def exceptions(section, va):
    data = elf.get_section_by_name(".gcc_except_table"+section[5:]).data()
    raw, rows = ctx["lsda"](va)
    print(hex(va), "object LSDA", data.hex(), "target", raw.hex())
    if not (data == raw):
        raise AssertionError()
    for i in range(len(data)):
        mutant = bytearray(data)
        mutant[i] ^= 1
        if not (mutant != raw):
            raise AssertionError()
    print(len(rows), "rows", len(data), "bytes and controls")


a = local("5first17h")
b = local("6second17h")
pair = local("7cleanup17h")
spec = [
    (35, 9, "release", 0x64df4a0), (70, 9, "release", 0x64df4a0),
    (82, 4, a, 0x5ce7e50), (94, 4, b, 0x5ce7f40),
    (120, 9, "handle", 0x64e17e0), (151, 9, "last", 0x64e17c8),
    (182, 9, "last", 0x64e17c8), (221, 9, "release", 0x64df4a0),
    (268, 9, "last", 0x64e17c8), (276, 9, h["panic"], 0x64df4c0),
    (301, 4, b, 0x5ce7f40), (327, 9, "handle", 0x64e17e0),
    (339, 4, pair, 0x5ce8130), (371, 9, "release", 0x64df4a0),
    (379, 4, h["resume"], 0x63f0a50), (385, 9, h["panic"], 0x64df4c0)]
for offset, kind, _, dest in spec:
    h["edge"](h["base"] + offset - (1 if kind == 4 else 2), dest)
h["compare"](elf, ".text.owner", h["base"], h["owner"], spec)
h["compare"](elf, pair, 0x5ce8130, h["pair"], h["refs"])
exceptions(".text.owner", h["base"])
exceptions(pair, 0x5ce8130)
