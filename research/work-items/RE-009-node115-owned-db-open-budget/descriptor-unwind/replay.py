"""RE-009. Follow the name collector's outer cleanup and test Rust ownership."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(here.parent / "retained-options/replay.py"))
raw, cs = r["raw"], r["cs"]
print("RE-009 node115", r["sha"](raw), "capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
entry = 0x3d5ed10
instructions = {}
for va, ranges in [
    (entry, [(0x3d5f20e, 0x3d5f222), (0x3d5fff7, 0x3d5ffff),
             (0x3d6024c, 0x3d60253), (0x3d602c9, 0x3d60327)]),
    (0x3d5bb40, [(0x3d5bb40, 0x3d5bba1)]),
    (0x3d5b7d0, [(0x3d5b7d0, 0x3d5b807)]),
]:
    body = r["extent"](va)
    print("FDE", hex(va), *map(hex, r["fde"][va]), r["sha"](body))
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        if any(lo <= i.address < hi for lo, hi in ranges):
            instructions[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

ls = r["fde"][entry][2]
assert raw[ls:ls+2] == b"\xff\x9b"
stream = io.BytesIO(raw[ls+2:ls+512])


def uleb():
    value = shift = 0
    while True:
        b = stream.read(1)[0]
        value |= (b & 127) << shift
        if b < 128:
            return value
        shift += 7


uleb()  # type table offset
assert stream.read(1) == b"\x01"
size = uleb()
end = stream.tell() + size
pads = []
while stream.tell() < end:
    pos = stream.tell()
    start, length, landing, action = (uleb() for _ in range(4))
    if entry + start <= 0x3d5f21d < entry + start + length:
        print("call-site", hex(ls+2+pos), stream.getvalue()[pos:stream.tell()].hex(),
              hex(entry+start), length, hex(entry+landing), action)
        pads.append((entry+landing, action))
assert stream.tell() == end and pads == [(0x3d5fff7, 0)]


def check(c):
    for a, dest in [(0x3d5f21d, 0x3dd6870), (0x3d5fffa, 0x3d6024c),
                    (0x3d60251, 0x3d602c9), (0x3d602ce, 0x3d5bb40),
                    (0x3d60308, 0x3d5b7d0), (0x3d5bb80, 0x3d92480),
                    (0x3d5bb8c, 0x3d5bba1), (0x3d5bb9f, 0x3d5bb70),
                    (0x3d5b7fd, 0x3d92480)]:
        assert c[a].operands[0].imm == dest
    for a, offset in [(0x3d5bb70, 32), (0x3d5bb76, 64), (0x3d5bb8e, 40),
                      (0x3d5bb97, 48), (0x3d5b7f6, 32)]:
        assert c[a].operands[1].mem.disp == offset
    load = c[0x3d5bb59]
    slot = load.address + load.size + load.operands[1].mem.disp
    assert slot == 0x64e4fb8 and r["slots"][slot] == 0x5d35930
    assert c[0x3d5bb74].op_str == "rbp"


check(instructions)
print("options RELATIVE 0x64e4fb8 -> 0x5d35930")
for a in [0x3d5fffa, 0x3d602ce, 0x3d5bb70, 0x3d5bb76, 0x3d5b7f6]:
    data = bytearray(instructions[a].bytes)
    data[-1] ^= 1
    try:
        check({**instructions, a: next(md.disasm(bytes(data), a))})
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
        sp.run(cmd + [here/"probe.rs", "--extern", f"db={lib}", "-o", exe], check=True)
        print("opt", opt, sp.check_output([exe], text=True).strip())
