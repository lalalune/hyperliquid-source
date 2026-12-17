"""Trace #115 column name collection and unwind. Run independent Rust only."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

assert __debug__
q = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(q.parent/"retained-options/replay.py"))
raw, fde, extent, cs = (r[k] for k in ("raw", "fde", "extent", "cs"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("node115", r["sha"](raw), "capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
import struct

code = {}
for a in (0x3d5ed10, 0x3dd6870, 0x37bf120, 0x141e960, 0x141e170, 0x3d93cf0):
    data = extent(a)
    print("FDE", hex(a), tuple(map(hex, fde[a])), r["sha"](data))
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    for i in ins:
        if a != 0x3d5ed10 or 0x3d5f20e <= i.address < 0x3d5f22c:
            code[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(a):
    i = code[a]
    return a+i.size+i.operands[-1].mem.disp


for a, dest in [(0x37bf163, 0x141e960), (0x141ea80, 0x141e170),
                (0x37bf1f3, 0x1680c30), (0x37bf214, 0x635de30),
                (0x3d93d0d, 0x635de30), (0x3d93d5b, 0x635de30)]:
    assert r["slots"][rip(a)] == dest
    print("RELATIVE", hex(a), hex(rip(a)), hex(dest))
where = rip(0x37bf1e2)
path = r["slots"][where]
length, line, col = struct.unpack_from("<QII", raw, where-8192+8)
assert raw[path:path+length].endswith(b"/rocksdb/src/db.rs")
msg = rip(0x37bf1d4)
assert raw[msg:msg+code[0x37bf1ee].operands[-1].imm] == b"called `Result::unwrap()` on an `Err` value"
print(hex(where), hex(path), "rocksdb/src/db.rs", line, col, hex(msg))
assert (line, col) == (629, 60)

# Rust cleanup-only call-site tables, uleb128 offsets from function entry.
for a, edges in [(0x37bf120, [(0x37bf17f, 0x37bf1fb), (0x37bf1f3, 0x37bf200)]),
                 (0x3dd6870, [(0x3dd68ff, 0x3dd6933)])]:
    ls = fde[a][2]
    assert raw[ls:ls+3] == bytes.fromhex("ffff01")
    table = raw[ls+4:ls+4+raw[ls+3]]
    print("LSDA", hex(ls), table.hex())
    stream = iter(table)

    def read():
        value = shift = 0
        while True:
            b = next(stream)
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    for site, pad in edges:
        start, size, landing, action = read(), read(), read(), read()
        assert a+start <= site < a+start+size and a+landing == pad and not action
        print("cleanup", hex(site), hex(pad))

for a, dest in [(0x3d5f21d, 0x3dd6870), (0x3dd68ff, 0x37bf120),
                (0x3dd6939, 0x3d93cf0), (0x37bf189, 0x37bf1c0),
                (0x37bf1a0, 0x37bf170), (0x141e9c6, 0x141eaa0)]:
    assert code[a].operands[0].imm == dest


def parameters(c):
    assert c[0x37bf170].operands[1].mem.disp == 48
    assert c[0x37bf175].operands[1].mem.disp == 56
    assert c[0x37bf189].mnemonic == "jno"
    assert c[0x141ea8e].operands[1].imm % (1 << 64) == 1 << 63
    assert c[0x37bf223].op_str == "rcx, rbp" and c[0x37bf223].mnemonic == "sub"
    assert c[0x37bf226].op_str == "qword ptr [rax], rcx"
    assert c[0x3d93d32].operands[1].imm == 0
    stride = c[0x37bf199].operands[1].imm
    assert stride == c[0x3d93d20].operands[1].imm == 16
    assert stride*c[0x37bf170].operands[1].mem.scale == 1 << c[0x37bf14c].operands[1].imm
    assert c[0x141e18f].operands[1].imm == 0
    return c[0x141e9b3].operands[1].imm, c[0x141e9c0].operands[1].imm, c[0x141e18f].operands[1].imm


limit, needle, terminator = parameters(code)
for a in (0x37bf175, 0x37bf199, 0x3d93d20, 0x141e18f, 0x3d93d32):
    b = bytearray(code[a].bytes)
    b[-1] ^= 1
    try:
        parameters({**code, a: next(md.disasm(bytes(b), a))})
    except AssertionError:
        print("rejected", hex(a))
    else:
        raise AssertionError(a)

# Evaluate the two-word aligned fast path followed by the scalar scan.
def position(buf):
    j = 0
    mask = code[0x141e9ec].operands[1].imm % (1 << 64)
    bias = code[0x141e9f6].operands[1].imm
    while len(buf)-j > limit:
        x, y = struct.unpack_from("<QQ", buf, j)
        if ((bias-x | x) & (bias-y | y) & mask) != mask:
            break
        j += code[0x141ea27].operands[1].imm
    return buf.find(bytes([needle]), j)


requests, expected = [], []
for n in range(9):
    for size in [0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 65, 129]:
        for j in range(-1, size):
            b = bytearray(("é"*(size//2)+"x"*(size%2)).encode())
            if j >= 0:
                b = bytearray(b"a"*size)
                b[j] = b[-1] = 0
            requests.append(f"{n} {b.hex()}")
            pos = position(b)
            order = int("012345678"[:n+1])
            expected.append(f"err {order} {pos}" if pos >= 0 else
                            f"ok 0 {b.hex()}{terminator:02x}")
payload = ("\n".join(requests)+"\n").encode()
print("inputs", len(expected), hashlib.sha256(payload).hexdigest())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libnode115_owned_db_open.rlib"
    exe = Path(tmp)/"probe"
    for level in ("0", "3"):
        rust = ["rustc", "--edition=2021", "-Copt-level="+level]
        sp.run(rust+["--crate-name=node115_owned_db_open", "--crate-type=rlib",
                     src/"lib.rs", "-o", lib], check=True)
        sp.run(rust+[q/"probe.rs", "--extern", f"node115_owned_db_open={lib}",
                     "-o", exe], check=True)
        output = sp.check_output([exe], input=payload)
        assert output.decode().splitlines() == expected
        print(level, len(expected), "matched", hashlib.sha256(output).hexdigest())
