"""Connect the scheduler's final handle to native thread and packet teardown."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess

root = Path(__file__).parent
prev = root.parent / "scheduler-owner-5ce86d0"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    owner = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h = owner["h"]
spawn = h["spawn"]
ctx = owner["ctx"]
print(ctx["digest"], "owner replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
driver = h["record"](0x5ce8b70, 0x5ce8d9f, "w2-thinlto")
thread = h["record"](0x5ce7c90, 0x5ce7d06, "w2-thinlto")
rows = spawn["landing"](0x5ce8b70, 0xca6ed8 + 0x72c310)
cleanup = spawn["landing"](0x5ce7c90, 0xca6ed8 + 0x72bf64)
spawn["sequence"](0x5ce8d07, "lea rdi, [rbx + 0xa0]")
h["edge"](0x5ce8d0e, 0x5ce7c90)
for site, dest in [(0x5ce8bce, 0x64dfe50), (0x5ce8be1, 0x64dfe58),
                   (0x5ce8bfb, 0x64ecc48), (0x5ce8cb0, 0x64ecc48)]:
    h["edge"](site, dest)
spawn["route"](rows, 0x5ce8be1, 0x5ce8c99)
spawn["route"](cleanup, 0x5ce7cb2, 0x5ce7cde)
h["slot"](0x64dfe58, 0x5c98b40)
h["slot"](0x64ecc48, 0x5ce8390)
rel, = [line for line in subprocess.check_output(
    ["readelf", "-Wr", "artifacts/node/115/hl-node"], text=True).splitlines()
        if line.startswith("00000000064dfe50 ")]
print(rel)
if not (rel.split()[2:] == ["R_X86_64_GLOB_DAT", "0000000000000000",
                            "pthread_detach@GLIBC_2.34", "+", "0"]):
    raise AssertionError()
elf = h["probe"](root, "thread")
spec = [(21, 9, "pthread_detach", 0x64dfe50), (36, 9, "first", 0x64dfe58),
        (66, 9, "second", 0x64ecc48), (100, 9, "second", 0x64ecc48),
        (108, 4, h["resume"], 0x63f0a50), (114, 9, h["panic"], 0x64df4c0)]
h["compare"](elf, ".text.cleanup", 0x5ce7c90, thread, spec)
table = elf.get_section_by_name(".gcc_except_table.cleanup").data()
print("object LSDA", table.hex())
if not (table == ctx["lsda"](0x5ce7c90)[0]):
    raise AssertionError()
