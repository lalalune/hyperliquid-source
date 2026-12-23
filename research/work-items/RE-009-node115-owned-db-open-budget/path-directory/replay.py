"""RE-009 #115 path split, early error returns and native arguments."""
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
print("RE-009 #115", r["sha"](raw), "capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for a, ranges in {
    0x3d5ed10: [(0x3d5ed27,0x3d5ed48), (0x3d5ee82,0x3d5f097),
                (0x3d5f2bb,0x3d5f2c9), (0x3d5f63b,0x3d5f658)],
    0x457d4d0: [(0x457d4dd,0x457d57f)],
    0x141ca00: [(0x141cacf,0x141cae0)],
    0x141e960: [(0x141e9b3,0x141e9d4),(0x141eaa0,0x141eaaf)],
    0x141ed40: [(0x141ed40,0x141ed79)],
    0x5c8f4c0: [(0x5c8f4da,0x5c8f4f4)],
    0x3dc2360: [], 0x3d92480: [], 0x5d35930: [], 0x5d33cb0: [], 0x5d39590: [],
}.items():
    body = r["extent"](a)
    print("FDE", hex(a), *map(hex, r["fde"][a]), r["sha"](body))
    for i in md.disasm(body, a):
        if any(lo <= i.address < hi for lo, hi in ranges):
            code[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def rip(i):
    return i.address + i.size + i.operands[-1].mem.disp

slots = {0x457d4ec:0x141ca00, 0x457d504:0x141e960, 0x457d547:0x141ed40,
         0x457d564:0x141e3a0, 0x3d5eef6:0x5c8f4c0, 0x3d5ef14:0x5ca5610,
         0x3d5ef31:0x141e3a0, 0x3d5f042:0x5d35930, 0x3d5f2c3:0x5d33cb0,
         0x3d5f652:0x5d39590}
for a, dest in slots.items():
    print("RELATIVE",hex(a),hex(rip(code[a])),hex(dest))

def check(c):
    for a, dest in slots.items():
        assert r["slots"].get(rip(c[a])) == dest
    for a, op in {
        0x3d5ee82:"call 0x3dc2360", 0x3d5ee94:"call 0x457d4d0",
        0x3d5eebe:"jno 0x3d5efb7", 0x3d5eed6:"mov dword ptr [rsp + 0x78], 0x1ff",
        0x3d5eede:"mov byte ptr [rsp + 0x7c], 1", 0x3d5eeeb:"mov rsi, qword ptr [rsp + 0x138]",
        0x3d5eef3:"mov rdx, r15", 0x3d5eeff:"je 0x3d5f097",
        0x3d5efad:"call 0x3d92480", 0x3d5efed:"call 0x3d92480",
        0x3d5f013:"jmp 0x3d5f03f", 0x3d5ef5e:"mov r13b, 1",
        0x3d5f039:"je 0x3d5fb94", 0x3d5f064:"call r15",
        0x3d5f067:"lea r14, [rbx + 0x40]", 0x3d5f071:"call 0x3d92480",
        0x3d5f2bb:"mov r14, qword ptr [rsp + 8]", 0x3d5f2c0:"mov rsi, r14",
        0x3d5f63b:"mov rsi, qword ptr [rsp + 8]",
    }.items():
        assert c[a].mnemonic+" "+c[a].op_str == op, hex(a)
    assert c[0x141cad5].operands[1].imm == 0xbfef and c[0x141cacf].operands[1].imm == 0xbd

check(code)
for a in [0x457d504,0x141cad5,0x3d5eebe,0x3d5eed6,0x3d5eede,0x3d5efad,
          0x3d5efed,0x3d5f067,0x3d5f63b,0x3d5f2c3]:
    data = bytearray(code[a].bytes)
    data[-1] ^= 1
    try:
        check({**code, a:next(md.disasm(data,a))})
    except AssertionError:
        print("rejected",hex(a),data.hex())
    else:
        raise AssertionError(hex(a))

def template(a):
    v = rip(code[a])
    size = raw[v]
    end = v+size+1
    assert raw[end] == 0xc0
    suffix = raw[end+1]
    stop = end+2+suffix
    if suffix:
        assert raw[stop] == 0
        stop += 1
    print("format",hex(v),raw[v:stop].hex())
    return raw[v+1:end], raw[end+2:end+2+suffix]

path, empty = template(0x457d553)
nul, tail = template(0x141ed62)
directory, suffix = template(0x3d5ef20)
assert not empty and not tail
rows = []
paths = [b"", b"/", b"a/b", b"\xe2\x82", b"\xf0\x9f\x92\xa9", b"\xed\xa0\x80"]
paths += [bytes([b])+b"/x" for b in range(256)]
paths += [b"x"*n + prefix + b"\0z\0" for n in [0,1,14,15,16,17,31,32,255,4095]
          for prefix in [b"", b"\xff", b"\xe1\x80", b"\xf0\x90\x80"]]
for value in paths:
    native = value.decode("utf8","replace").encode()
    if 0 in native:
        cases = [("nul", path+nul+str(native.index(0)).encode())]
    else:
        cases = [("directory",directory+b"synthetic"+suffix), ("open",native+b"\0")]
    for outcome, expected in cases:
        rows.append(f"{value.hex()}|{outcome}|{expected.hex()}\n")
fixtures = "".join(rows).encode()
print("fixtures",len(rows),r["sha"](fixtures))
with tempfile.TemporaryDirectory() as tmp:
    lib, exe = Path(tmp)/"libdb.rlib", Path(tmp)/"probe"
    for opt in [0,3]:
        cmd = ["rustc","--edition=2021","-C",f"opt-level={opt}"]
        sp.run(cmd+["--crate-name","db","--crate-type=lib","src/node115-owned-db-open/lib.rs",
                    "-o",lib],check=True)
        sp.run(cmd+[here/"probe.rs","--extern",f"db={lib}","-o",exe],check=True)
        print("opt",opt,sp.check_output([exe],input=fixtures).decode().strip())
