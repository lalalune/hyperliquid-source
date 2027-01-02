"""Resolve task trailer ownership through both levels of last-reference cleanup."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).parent
prev = root.parent / "stage-cleanup-15dc090"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    stage = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
print(stage["ctx"]["digest"], "stage replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
record, edge, slot, compare = (stage[k] for k in ("record", "edge", "slot", "compare"))
spawn = stage["spawn"]
elf = stage["build"](root, "trailer")
with tempfile.TemporaryDirectory() as tmp:
    test = Path(tmp) / "check"
    subprocess.run(["rustc", "--edition=2021", "--test", "trailer.rs", "-o", test],
                   cwd=root, check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([test], text=True)):
        raise AssertionError()
    print("synthetic strong/weak counts, panic, sentinel and four layouts passed")
slot(0x64dfdc0, 0x5ce8580)
slot(0x64df4c0, 0x1680cab)
slot(0x64dfdb8, 0x5ce86d0)
panic = "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"
resume = "_Unwind_Resume"
for caller, base, offset in [(0x146fa10, 0x1471d30, 0x39b3f8),
                             (0x15e4ea0, 0x15ded90, 0x3b631c)]:
    spawn["sequence"](caller + 167, "lea rdi, [rbx + 0x50]")
    edge(caller + 171, base)
    for off in [71, 150]:
        edge(caller + off, 0x64dfdc0)
    edge(caller + 21, 0x64dfdb8)
    target = record(base, base + 111, "w20-unattributed-a")
    compare(elf, ".text.destroy", base, target,
            [(54, 9, "last", 0x64dfdc0), (93, 9, "last", 0x64dfdc0),
             (101, 4, resume, 0x63f0a50), (107, 9, panic, 0x64df4c0)])
    rows = spawn["landing"](base, 0xca6ed8 + offset)
    raw, _ = stage["ctx"]["lsda"](base)
    if not (raw == elf.get_section_by_name(".gcc_except_table.destroy").data()):
        raise AssertionError()
    if not (rows[0] == (base+20, base+23, base+66, 0)):
        raise AssertionError()
    if not (rows[2] == (base+88, base+97, base+105, 1)):
        raise AssertionError()
    for off in [52, 91]:
        edge(base + off, 0x64dfdc0)
    edge(base + 100, 0x63f0a50)
    edge(base + 105, 0x64df4c0)
weak, = [s.name for s in elf.iter_sections() if s.name.startswith(".text._ZN7trailer4weak17h")]
slow = record(0x5ce8580, 0x5ce8618, "revm-w18")
cleanup = record(0x5ce7e00, 0x5ce7e50, "tokio-driver")
compare(elf, ".text.slow", 0x5ce8580, slow,
        [(120, 9, "release", 0x64df4a0), (140, 4, weak, 0x5ce7e00),
         (148, 4, resume, 0x63f0a50)])
compare(elf, weak, 0x5ce7e00, cleanup, [(75, 9, "release", 0x64df4a0)])
lsda = stage["table"](0x5ce8580, 0x72c1c8)
if not (lsda == bytes.fromhex("ffff010928028201002a6e0000")):
    raise AssertionError()
if not (elf.get_section_by_name(".gcc_except_table.slow").data() == lsda + bytes(3)):
    raise AssertionError()
for site, dest in [(0x5ce85f6, 0x64df4a0), (0x5ce7e49, 0x64df4a0),
                   (0x5ce860b, 0x5ce7e00), (0x5ce8613, 0x63f0a50)]:
    edge(site, dest)
print("two 28-byte trailer LSDAs and 13-byte slow LSDA match")
