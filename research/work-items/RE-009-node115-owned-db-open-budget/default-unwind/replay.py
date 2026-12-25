"""RE-009 #115 default failure landing pad and descriptor lifetimes."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(here.parent / "descriptor-unwind/replay.py"))
r, md = prior["r"], prior["md"]
print("RE-009 node115", r["sha"](r["raw"]), "capstone", r["cs"].__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
entry = prior["entry"]
body = r["extent"](entry)
print("FDE", hex(entry), *map(hex, r["fde"][entry]), r["sha"](body))
code = {i.address: i for i in md.disasm(body, entry)}
for a, i in code.items():
    if (0x3d5f141 <= a < 0x3d5f160 or 0x3d5fe7e <= a < 0x3d5fe97 or
            0x3d60239 <= a < 0x3d60253 or 0x3d602c9 <= a < 0x3d60327):
        print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

# Reuse the validated LSDA stream and ULEB decoder of the adjacent call.
stream, uleb = prior["stream"], prior["uleb"]
stream.seek(0)
uleb()
assert stream.read(1) == b"\x01"
size = uleb()
end = stream.tell() + size
rows = []
while stream.tell() < end:
    pos = stream.tell()
    start, length, pad, action = (uleb() for _ in range(4))
    if entry + start <= 0x3d5fe91 < entry + start + length:
        rows.append((entry + start, length, entry + pad, action))
        print("LSDA", hex(prior["ls"]+2+pos), stream.getvalue()[pos:stream.tell()].hex(), rows[-1])
assert rows == [(0x3d5fe7e, 25, 0x3d60239, 0)]

def check(c):
    for a, slot, dest in [(0x3d5f151, 0x64e6c58, 0x5d35660),
                          (0x3d60246, 0x64df4a0, 0x635de30)]:
        i = c[a]
        assert i.mnemonic == "call" and a+i.size+i.operands[0].mem.disp == slot
        assert r["slots"][slot] == dest
    for a, op in [(0x3d5f157, "test rax, rax"), (0x3d5f15a, "je 0x3d5fe7e"),
                  (0x3d6023c, "mov esi, 7"), (0x3d60241, "mov rdi, rbx"),
                  (0x3d60251, "jmp 0x3d602c9"), (0x3d602ce, "call 0x3d5bb40"),
                  (0x3d602d3, "xor r13d, r13d"), (0x3d60308, "call 0x3d5b7d0"),
                  (0x3d60310, "je 0x3d6031f")]:
        assert c[a].mnemonic+" "+c[a].op_str == op, hex(a)

check(code)
for a in [0x3d5f151, 0x3d5f15a, 0x3d6023c, 0x3d60246, 0x3d60251, 0x3d602d3, 0x3d60310]:
    data = bytearray(code[a].bytes)
    data[-1] ^= 1
    try:
        check({**code, a: next(md.disasm(bytes(data), a))})
    except AssertionError:
        print("rejected", hex(a), data.hex())
    else:
        raise AssertionError(hex(a))

with tempfile.TemporaryDirectory() as tmp:
    lib = Path(tmp)/"libdb.rlib"
    exe = Path(tmp)/"probe"
    for opt in [0, 3]:
        cmd = ["rustc", "--edition=2021", "-C", f"opt-level={opt}", "-C", "panic=unwind"]
        sp.run(cmd + ["--crate-name", "db", "--crate-type=lib",
                      "src/node115-owned-db-open/lib.rs", "-o", lib], check=True)
        for name in ["probe.rs", "words.rs"]:
            sp.run(cmd + [here/name, "--extern", f"db={lib}", "-o", exe], check=True)
            print("opt", opt, sp.check_output([exe], text=True).strip())
