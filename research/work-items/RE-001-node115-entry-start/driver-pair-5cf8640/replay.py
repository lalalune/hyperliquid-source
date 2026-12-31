"""Place pool and its local receiver cleanup from one compiler object."""
import contextlib
import hashlib
import io
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

root = Path(__file__).parent
prev = root.parent / "receiver-close-5cf8750"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    prior = runpy.run_path(str(prev / "replay.py"))
assert log.getvalue() == (prev / "offline.txt").read_text()
h, ctx = prior["h"], prior["ctx"]
print(ctx["digest"], "receiver replay", hashlib.sha256(log.getvalue().encode()).hexdigest(), flush=True)
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"test"
    subprocess.run(["rustc", "--edition=2021", "--test", "pool.rs", "-o", exe],
                   cwd=root, check=True)
    result = subprocess.check_output([exe, "--test-threads=1"], text=True)
    assert "2 passed; 0 failed" in result
    print("24 pool cases plus receiver matrix passed", flush=True)
    obj = Path(tmp)/"pool.o"
    cmd = ["rustc", "--edition=2021", "--crate-type=cdylib", "-O",
           "-Cllvm-args=-inline-threshold=500", "--emit=obj", "pool.rs"]
    print(cmd, flush=True)
    def build():
        subprocess.run(cmd+["-o", obj], cwd=root, check=True)
        return obj.read_bytes()
    data = build()
    assert data == build()
    print("two builds", hashlib.sha256(data).hexdigest(), flush=True)
elf = ELFFile(io.BytesIO(data))


def section(fragment):
    name, = [s.name for s in elf.iter_sections()
             if s.name.startswith(".text.") and fragment in s.name]
    return name


shutdown = section("4pool8shutdown17h")
receiver = section("drop_in_place$LT$pool..receiver..Receiver$GT$")
fde, = re.findall(r"^0072d98c .* pc=0000000005cf3fe0\.\.0000000005cf4536$", ctx["frames"], re.M)
print("shutdown boundary", fde, flush=True)
h["slot"](0x64e17e0, 0x5ce8b70)
h["slot"](0x64e17e8, 0x5ce84d0)
prior["check"]("drop_pool", elf, 0x5cf8640, 0x5cf874c, 0x72e4b8, [
    (14, 4, shutdown, 0x5cf3fe0), (32, 9, "release_driver", 0x64e17e0),
    (172, 9, "finish", 0x64e17e8), (209, 9, "finish", 0x64e17e8),
    (217, 9, h["panic"], 0x64df4c0), (238, 9, "release_driver", 0x64e17e0),
    (250, 4, receiver, 0x5cf8750), (258, 4, h["resume"], 0x63f0a50),
    (264, 9, h["panic"], 0x64df4c0)],
    [(0x5cf864d, 0x5cf871d), (0x5cf865e, 0x5cf86f6),
     (0x5cf86a4, 0x5cf86fb), (0x5cf86c5, 0x5cf86fb)])
prior["check"](receiver[6:], elf, 0x5cf8750, 0x5cf880e, 0x72e4f8, [
    (140, 9, "finish", 0x64e17e8), (172, 9, "finish", 0x64e17e8),
    (180, 4, h["resume"], 0x63f0a50), (186, 9, h["panic"], 0x64df4c0)],
    [(0x5cf8794, 0x5cf87e6), (0x5cf87b5, 0x5cf87e6)])

# Resolve incoming direct calls by decoding forward from the builder FDE.
builder, = re.findall(r"^0072e890 .* pc=0000000005cf9600\.\.0000000005cfa8b1$", ctx["frames"], re.M)
print(builder, flush=True)
start, end = 0x5cf9600, 0x5cfa8b1
code = prior["spawn"]["window"](start, end-start)
instructions = list(ctx["md"].disasm(code, start))
assert sum(i.size for i in instructions) == len(code)
calls = []
for j, i in enumerate(instructions):
    if i.mnemonic == "call" and i.op_str == "0x5cf8640":
        arg = instructions[j-1]
        print(hex(arg.address), arg.bytes.hex(), arg.mnemonic, arg.op_str, flush=True)
        assert (arg.mnemonic, arg.op_str) == ("lea", "rdi, [rsp + 0x50]")
        h["edge"](i.address, 0x5cf8640)
        calls.append(i.address)
assert calls == [0x5cfa81a, 0x5cfa87f]
