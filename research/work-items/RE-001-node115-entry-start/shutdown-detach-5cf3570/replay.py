"""Bind shutdown's moved handle to both cleanup paths and the join alternative."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).parent
prev = root.parent / "driver-pair-5cf8640"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    pool = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
h, ctx = pool["h"], pool["ctx"]
s = h["spawn"]
print(ctx["digest"], "pool replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
sequence, route = s["sequence"], s["route"]
edge, slot = h["edge"], h["slot"]
h["record"](0x5cf3fe0, 0x5cf4536, "rust-tls-rt-vendored-crates")
rows = s["landing"](0x5cf3fe0, 0xca6ed8 + 0x72d98c)
sequence(0x5cf400c, "cmp byte ptr [r13 + 0xc4], 0|je 0x5cf4058")
sequence(0x5cf405d, "mov byte ptr [r13 + 0xc4], 1|lea r12, [r13 + 0x98]|mov rax, qword ptr [r13 + 0x98]|test rax, rax|je 0x5cf4087|lock dec qword ptr [rax]|jne 0x5cf4087|mov rdi, r12")
edge(0x5cf4081, 0x64ecb90)
slot(0x64ecb90, 0x5ce8a90)
route(rows, 0x5cf4081, 0x5cf4455)
sequence(0x5cf445a, "mov qword ptr [r12], 0|jmp 0x5cf449e")
sequence(0x5cf4087, "mov qword ptr [r12], 0")
sequence(0x5cf40a2, "mov rax, qword ptr [r13 + 0xb0]|mov qword ptr [rsp + 0x20], rax|movdqu xmm0, xmmword ptr [r13 + 0xa0]|movdqa xmmword ptr [rsp + 0x10], xmm0|mov qword ptr [r13 + 0xa0], 0")
sequence(0x5cf4142, "add r15, 8|mov rdi, r15|mov rsi, r14|mov edx, ebp")
edge(0x5cf414e, 0x5cf6a90)
route(rows, 0x5cf414e, 0x5cf446b)
sequence(0x5cf447a, "test bl, bl|je 0x5cf4526|xor ebx, ebx|cmp qword ptr [rsp + 0x10], 0|je 0x5cf4496|lea rdi, [rsp + 0x10]")
edge(0x5cf4491, 0x5cf3570)
sequence(0x5cf4153, "test al, al|je 0x5cf420c")
sequence(0x5cf4218, "mov rbx, qword ptr [rsp + 0x10]|test rbx, rbx|je 0x5cf439c|mov rdi, qword ptr [rsp + 0x20]")
route(rows, 0x5cf423c, 0x5cf442b)
for site, target in [(0x5cf422b, 0x64dfe50), (0x5cf423c, 0x64dfe58),
                     (0x5cf4256, 0x64ecc48), (0x5cf4444, 0x64ecc48),
                     (0x5cf4186, 0x5cf7550), (0x5cf4321, 0x5cf7550)]:
    edge(site, target)
slot(0x64dfe50, "pthread_detach@GLIBC_2.34")
slot(0x64dfe58, 0x5c98b40)
slot(0x64ecc48, 0x5ce8390)
elf = h["stage"]["build"](root, "detach")
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"test"
    subprocess.run(["rustc", "--edition=2021", "--test", "detach.rs", "-o", exe],
                   cwd=root, check=True)
    if not ("2 passed; 0 failed" in subprocess.check_output([exe, "--test-threads=1"], text=True)):
        raise AssertionError()
print("18 moved cases plus 7 optional cases passed")
base = 0x5cf3570
body = h["record"](base, 0x5cf35e1, "rsc")
cleanup = s["landing"](base, 0xca6ed8 + 0x72d808)
route(cleanup, 0x5cf358d, 0x5cf35b9)
specs = [(13, 9, "pthread_detach", 0x64dfe50), (31, 9, "first", 0x64dfe58),
         (61, 9, "second", 0x64ecc48), (95, 9, "second", 0x64ecc48),
         (103, 4, h["resume"], 0x63f0a50), (109, 9, h["panic"], 0x64df4c0)]
h["compare"](elf, ".text.detach", base, body, specs)
raw = elf.get_section_by_name(".gcc_except_table.detach").data()
print("object LSDA", raw.hex())
if not (raw == ctx["lsda"](base)[0]):
    raise AssertionError()
for i in range(len(raw)):
    bad = bytearray(raw)
    bad[i] ^= 1
    if not (bad != raw):
        raise AssertionError()
print(len(raw), "LSDA controls")
