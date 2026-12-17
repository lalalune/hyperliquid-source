"""Static #115 default family analysis. Execute only the independent Rust probe."""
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
import itertools
import struct

code = {}
for start, ranges in [
    (0x3d5ed10, [(0x3d5edcc, 0x3d5eddc), (0x3d5ee28, 0x3d5ee87),
                 (0x3d5f0af, 0x3d5f222), (0x3d5f2a8, 0x3d5f2c9),
                 (0x3d5fab2, 0x3d5facf), (0x3d5fe7e, 0x3d5fe9c)]),
    (0x43bbb80, [(0x43bbb80, 0x43bbbe4)]),
    (0x5d35660, [(0x5d35660, 0x5d356ad)]),
]:
    data = extent(start)
    print("FDE", hex(start), tuple(map(hex, fde[start])), r["sha"](data))
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    for lo, hi in ranges:
        part = [i for i in ins if lo <= i.address < hi]
        assert sum(i.size for i in part) == hi-lo
        for i in part:
            code[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp


for site, dest in [(0x3d5f151, 0x5d35660), (0x3d5f1c4, 0x43bbb80),
                   (0x3d5f2c3, 0x5d33cb0), (0x3d5fe91, 0x5c75b60)]:
    slot = rip(code[site])
    assert code[site].mnemonic == "call" and r["slots"][slot] == dest
    print("RELATIVE", hex(site), hex(slot), hex(dest))
msg = rip(code[0x3d5fe7e])
size = code[0x3d5fe8c].operands[-1].imm
where = rip(code[0x3d5fe85])
path = r["slots"][where]
length, line, col = struct.unpack_from("<QII", raw, where-8192+8)
assert raw[path:path+length].endswith(b"/rocksdb/src/db_options.rs")
assert (line, col) == (3065, 13)
assert raw[msg:msg+size] == b"Could not create RocksDB options"
print(hex(msg), raw[msg:msg+size], hex(where), hex(path), "db_options.rs", line, col)
for site, name, dest in [
    (0x3d5ee82, "call", 0x3dc2360), (0x3d5f0b2, "je", 0x3d5f2a8),
    (0x3d5f107, "je", 0x3d5f12d), (0x3d5f10f, "jne", 0x3d5f100),
    (0x3d5f126, "jne", 0x3d5f100), (0x3d5f128, "jmp", 0x3d5f20e),
    (0x3d5f15a, "je", 0x3d5fe7e), (0x3d5f1bd, "jne", 0x3d5f1ca),
    (0x3d5f21d, "call", 0x3dd6870)]:
    i = code[site]
    assert (i.mnemonic, i.operands[-1].imm) == (name, dest)
assert code[0x3d5f109].operands[0].mem.disp == 56
assert code[0x3d5f111].operands[1].mem.disp == 48
assert code[0x3d5f100].operands[1].imm == 64
assert code[0x43bbbac].operands[1].imm == 64


def decode(c):
    width = c[0x3d5f109].operands[1].imm
    split = c[0x3d5f11c].operands[1].mem.disp
    words = [c[site].operands[1].imm for site in (0x3d5f0e5, 0x3d5f0ea)]
    appended = bytearray(c[0x3d5f12d].operands[1].imm)
    for site in (0x3d5f144, 0x3d5f14b):
        loc, value = c[site].operands
        struct.pack_into("<I", appended, loc.mem.disp, value.imm)
    assert width == len(appended) == split+4
    assert [struct.unpack_from("<I", appended, off)[0] for off in (0, split)] == words
    return width, split, words, bytes(appended)


width, split, words, default = decode(code)
print("derived name", default.hex())
for site in [0x3d5f0e5, 0x3d5f0ea, 0x3d5f109, 0x3d5f144, 0x3d5f14b]:
    b = bytearray(code[site].bytes)
    b[-1] ^= 1
    try:
        decode({**code, site: next(md.disasm(b, site))})
    except AssertionError:
        print("rejected", hex(site))
    else:
        raise ValueError(site)


def matches(name):
    if len(name) != width:
        return False
    x, y = (struct.unpack_from("<I", name, off)[0] for off in (0, split))
    return ((x ^ words[0]) | (y ^ words[1])) == 0


alphabet = [default, b"", b"DEFAULT", b"x", b"default\0", "défaut".encode()]
inputs = [seq for n in range(5) for seq in itertools.product(alphabet, repeat=n)]
for j in range(width):
    for byte in range(128):
        inputs.append((default[:j]+bytes([byte])+default[j+1:],))
inputs.extend([(b"x",)*n for n in [5, 7, 8, 16, 31, 32, 257]])
requests, expected = [], []
for names in inputs:
    for spare in [0, 1, 8]:
        count = len(names)
        cap = count+spare
        add = int(bool(names) and not any(map(matches, names)))
        if add and cap == count:
            twice = cap*2
            cap = (twice if twice >= code[0x43bbb91].operands[1].imm
                   else code[0x43bbb95].operands[1].imm)
        requests.append(str(spare)+" "+" ".join("x"+s.hex() for s in names))
        expected.append(f"{add} {count+add} {cap} {count+1}" + (" "+default.hex() if add else ""))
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
