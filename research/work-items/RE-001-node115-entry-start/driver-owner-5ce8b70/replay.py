"""Compare both driver destruction scopes and the outlined thread cleanup."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy

root = Path(__file__).parent
prev = root.parent / "driver-thread-5ce7c90"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    t = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h = t["h"]
print(t["ctx"]["digest"], "thread replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
elf = h["probe"](root, "driver")
print("9 injection selections x 3 layouts")
base = 0x5ce8b70
h["slot"](0x64ecb90, 0x5ce8a90)
h["slot"](0x64df4a0, 0x635de30)


def local(prefix):
    name, = [s.name for s in elf.iter_sections() if s.name.startswith(".text._ZN6driver"+prefix)]
    return name


def exceptions(name, address):
    data = elf.get_section_by_name(".gcc_except_table"+name[5:]).data()
    raw, rows = t["ctx"]["lsda"](address)
    print(hex(address), "object LSDA", data.hex(), "target", raw.hex())
    if not (data == raw):
        raise AssertionError()
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        if not (bad != raw):
            raise AssertionError()
    print(len(rows), "rows", len(raw), "bytes and controls")


thread = local("6thread17h")
io_drop = local("2io17h")
panic = h["panic"]
spec = [
    (0x10, 4, local("4rows17h"), 0x5ce1b10), (0x28, 9, "release", 0x64df4a0),
    (0x47, 9, "other", 0x64ecb90), (0x60, 9, "pthread_detach", 0x64dfe50),
    (0x73, 9, "first", 0x64dfe58), (0x8d, 9, "second", 0x64ecc48),
    (0x96, 4, io_drop, 0x5cf0040), (0xaa, 9, "last", 0x64e17c8),
    (0xc9, 9, "last", 0x64e17c8), (0xe8, 9, "last", 0x64e17c8),
    (0x10a, 9, "release", 0x64df4a0), (0x142, 9, "second", 0x64ecc48),
    (0x14a, 9, panic, 0x64df4c0), (0x174, 9, "release", 0x64df4a0),
    (0x193, 9, "other", 0x64ecb90), (0x19f, 4, thread, 0x5ce7c90),
    (0x1a8, 4, io_drop, 0x5cf0040), (0x1bc, 9, "last", 0x64e17c8),
    (0x1db, 9, "last", 0x64e17c8), (0x1fa, 9, "last", 0x64e17c8),
    (0x217, 9, "release", 0x64df4a0), (0x21f, 4, h["resume"], 0x63f0a50),
    (0x225, 9, panic, 0x64df4c0), (0x22b, 9, panic, 0x64df4c0)]
for offset, kind, _, dest in spec:
    h["edge"](base + offset - (1 if kind == 4 else 2), dest)
for call, pad in [(0xf, 0x15d), (0x45, 0x14e), (0x71, 0x129), (0x8b, 0x124),
                  (0x95, 0x158), (0xa8, 0x153), (0xc7, 0x11c), (0xe6, 0x114)]:
    h["spawn"]["route"](t["rows"], base+call, base+pad)
    print("unwind", hex(base+call), hex(base+pad))
h["compare"](elf, ".text.driver", base, t["driver"], spec)
h["compare"](elf, thread, 0x5ce7c90, t["thread"], t["spec"])
exceptions(".text.driver", base)
exceptions(thread, 0x5ce7c90)
