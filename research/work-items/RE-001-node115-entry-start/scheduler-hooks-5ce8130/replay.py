"""Verify the scheduler pair and the five ways out of normal destruction."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).parent
prev = root.parent / "trailer-release-15ded90"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    trailer = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
stage = trailer["stage"]
spawn = trailer["spawn"]
print(stage["ctx"]["digest"], "trailer replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
record, edge, slot, compare, panic, resume = (
    trailer[k] for k in ("record", "edge", "slot", "compare", "panic", "resume"))


def probe(folder, name):
    elf = stage["build"](folder, name)
    with tempfile.TemporaryDirectory() as tmp:
        test = Path(tmp) / "check"
        subprocess.run(["rustc", "--edition=2021", "--test", name+".rs", "-o", test],
                       cwd=folder, check=True)
        if not ("1 passed; 0 failed" in subprocess.check_output([test], text=True)):
            raise AssertionError()
        print(name, "synthetic tests passed")
    return elf


spawn["sequence"](0x15e4ea7, "mov rax, qword ptr [rdi + 0x20]|lock dec qword ptr [rax]|jne 0x15e4ebb|lea rdi, [rbx + 0x20]")
edge(0x15e4eb5, 0x64dfdb8)
slot(0x64dfdb8, 0x5ce86d0)
slot(0x64e17c8, 0x5ce8580)
slot(0x64dfdc0, 0x5ce8580)
slot(0x64e17e0, 0x5ce8b70)
base = 0x5ce86d0
owner = record(base, 0x5ce8855, "rust-vendor-w6-rust-alloc")
rows = spawn["landing"](base, 0xca6ed8 + 0x72c244)
for site, dest, pad in [
        (0x5ce8721, 0x5ce7e50, 0x5ce87f2), (0x5ce872d, 0x5ce7f40, 0x5ce87ed),
        (0x5ce8746, 0x64e17e0, 0x5ce87e8), (0x5ce8765, 0x64e17c8, 0x5ce87be),
        (0x5ce8784, 0x64e17c8, 0x5ce87b9)]:
    edge(site, dest)
    spawn["route"](rows, site, pad)
spawn["sequence"](0x5ce881b, "lea rdi, [rbx + 0x200]")
edge(0x5ce8822, 0x5ce8130)
edge(0x5ce87da, 0x64e17c8)
hooks = probe(root, "hooks")
pair = record(0x5ce8130, 0x5ce81a6, "tokio-scheduler")
refs = [(off, 9, "last", 0x64e17c8) for off in [26, 61, 100]]
refs.extend([(108, 4, resume, 0x63f0a50), (114, 9, panic, 0x64df4c0)])
compare(hooks, ".text.hooks", 0x5ce8130, pair, refs)
cleanup = spawn["landing"](0x5ce8130, 0xca6ed8 + 0x72c0c0)
spawn["route"](cleanup, 0x5ce8148, 0x5ce8179)
if not (stage["ctx"]["lsda"](0x5ce8130)[0] == hooks.get_section_by_name(".gcc_except_table.hooks").data()):
    raise AssertionError()
for site in [0x5ce8148, 0x5ce816b, 0x5ce8192]:
    edge(site, 0x64e17c8)
