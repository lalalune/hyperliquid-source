"""Compare joined and retained packet cleanup."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
prev = root.parent / "shutdown-detach-5cf3570"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    parent = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h, ctx, s = (parent[k] for k in ("h", "ctx", "s"))
print(ctx["digest"], "shutdown replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
edge, slot = h["edge"], h["slot"]
seq = s["sequence"]
h["record"](0x5cf7550, 0x5cf76ae, "rust-tls-rt-rust-std")
edge(0x5cf7564, 0x64e1590)
slot(0x64e1590, "pthread_join@GLIBC_2.34")
seq(0x5cf7572, "mov rcx, qword ptr [rbx + 8]")
seq(0x5cf75a3, "lea r12, [rbx + 8]|mov rax, qword ptr [r12]|mov r14, qword ptr [rax + 0x20]|mov r15, qword ptr [rax + 0x28]|test byte ptr [rax + 0x18], 1|mov qword ptr [rax + 0x18], 0|je 0x5cf7652")
seq(0x5cf75ea, "mov rax, r14|mov rdx, r15")
for site in (0x5cf75e4, 0x5cf769a, 0x5cf35ab, 0x5cf35cd):
    edge(site, 0x64ecc48)
slot(0x64ecc48, 0x5ce8390)
slot(0x64ecc50, 0x5ce8660)
edge(0x5ce8675, 0x64dfe58)
slot(0x64dfe58, 0x5c98b40)
slot(0x64df4a0, 0x635de30)
h["record"](0x5cfc3e0, 0x5cfc54e, "rsc")
seq(0x5cfc446, "mov qword ptr [rbx + 8], 0|mov rax, qword ptr [rbx]")
seq(0x5cfc418, "call rax")
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"test"
    subprocess.run(["rustc", "--edition=2021", "--test", "result.rs", "-o", exe],
                   cwd=root, check=True)
    if not ("1 passed; 0 failed" in subprocess.check_output([exe], text=True)):
        raise AssertionError()
    print("210 synthetic packet cases passed")
    obj = Path(tmp)/"result.o"
    cmd = ["rustc", "--edition=2021", "--crate-type=cdylib", "-O",
           "-Cllvm-args=-inline-cold-callsite-threshold=90", "--emit=obj", "result.rs"]
    def build():
        subprocess.run(cmd+["-o", obj], cwd=root, check=True)
        return obj.read_bytes()
    data = build()
    if not (data == build()):
        raise AssertionError()
    print(cmd, "two builds", hashlib.sha256(data).hexdigest())
elf = ELFFile(io.BytesIO(data))
names = [sec.name for sec in elf.iter_sections() if sec.name.startswith(".text.")]
process, = [n for n in names if "6result7process" in n]
outcome, = [n for n in names if "drop_in_place$LT$result..Outcome$GT$" in n]
a, b = 0x5ce8390, 0x5ce7d70
packet = h["record"](a, 0x5ce84c4, "w4-thinlto-rust-alloc")
result = h["record"](b, 0x5ce7dff, "rsc")
rows = s["landing"](a, 0xca6ed8 + 0x72c138)
for site, pad in [(0x5ce83a2, 0x5ce8476), (0x5ce83b8, 0x5ce8471),
                  (0x5ce83de, 0x5ce8440)]:
    s["route"](rows, site, pad)
outer = ctx["lsda"](a)[0]
inner = h["stage"]["table"](b, 0x72bfdc)
if not (inner[4:8] == bytes([0x20, 5, 0x5a, 0])):
    raise AssertionError()
for name, va, body, table, spec in [
    ("dispose", a, packet, outer, [
        (0x13, 4, process, 0x5cfc3e0), (0x2a, 9, "finish", 0x64ecc50),
        (0x78, 9, "release", 0x64df4a0), (0xa0, 9, "release", 0x64df4a0),
        (0xdb, 9, "release", 0x64df4a0), (0xfc, 9, "finish", 0x64ecc50),
        (0x105, 4, outcome, b), (0x122, 9, "release", 0x64df4a0),
        (0x12a, 4, h["resume"], 0x63f0a50), (0x130, 9, h["panic"], 0x64df4c0)]),
    (outcome[6:], b, result, inner, [
        (0x50, 9, "release", 0x64df4a0), (0x83, 9, "release", 0x64df4a0),
        (0x8b, 4, h["resume"], 0x63f0a50)])]:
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
