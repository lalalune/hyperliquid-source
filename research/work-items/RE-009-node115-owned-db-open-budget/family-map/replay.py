"""Verify #115 family tables through the native call and handle scan."""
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
code = {}
import itertools
import json
import struct

insert = 0x3901200
for a, lo, hi in [(0x3d5ed10, 0x3d5f6f4, 0x3d5f7c7),
                  (insert, insert, 0x39013a2), (0x3706690, 0, 0)]:
    data = extent(a)
    print("FDE", hex(a), tuple(map(hex, fde[a])), r["sha"](data))
    for i in md.disasm(data, a):
        if lo <= i.address < hi:
            code[i.address] = i
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert sum(i.size for k,i in code.items() if lo <= k < hi) == hi-lo

# Check the registered, unlinked Rust dependency independently of our semantics probe.
wave = q.parents[1]/"RE-002-node115-zforks-wave4-byte-matches"
rec, = [x for x in json.loads((wave/"records.json").read_text(encoding="utf-8"))["records"]
        if x["start"] == insert]
off = rec["source_offset"]
target = extent(insert)
body = (wave/"bodies.bin").read_bytes()[off:off+rec["size"]]
assert len(body) == len(target) and r["sha"](body) == rec["source_body_sha256"]
assert r["sha"](target) == rec["target_body_sha256"]
fields = [(x["offset"], x["kind"], x["width"], x["addend"]) for x in rec["relocations"]]
assert fields == [(144,9,4,-4),(256,9,4,-4),(394,4,4,-4)]
assert extent(0x3706690) == (q.parents[1]/"RE-002-node115-btree-entry-link/linked-code.bin").read_bytes()[11056:11424]
print(rec["symbol"], r["sha"](body), "raw equal", sum(a==b for a,b in zip(body,target)), len(body))
print("raw differences", [(i,a,b) for i,(a,b) in enumerate(zip(body,target)) if a!=b])
assert r["slots"][0x64df4a0] == 0x635de30
for line in r["output"]("readelf", "-Wr", r["node"]).splitlines():
    if line.startswith("00000000064dfb50 "):
        assert "memcmp@GLIBC" in line
        print(line)
        break
else:
    raise AssertionError("memcmp")
placed = bytearray(body)
for (pos,kind,width,addend), dest in zip(fields, [0x64dfb50,0x64df4a0,0x3706690]):
    print("binding", pos, kind, hex(dest))
    struct.pack_into("<i", placed, pos, dest+addend-insert-pos)
assert placed == target
print("observed bindings equal", len(target), r["sha"](placed))


def decode(c):
    for site, op, args in [
        (0x3d5f729,"mov","rdx, qword ptr [rdi + r14]"),
        (0x3d5f72d,"mov","r12, qword ptr [r15 + r14*8 + 0x38]"),
        (0x3d5f73f,"mov","r15, qword ptr [r15 + r14*8 + 0x30]"),
        (0x3d5f7a2,"call","0x3901200"), (0x3d5f7c1,"jne","0x3d5f720"),
        (0x3901211,"mov","r8, rdx"), (0x3901287,"cmovb","rdx, r14"),
        (0x3901298,"cmovne","r15, rax"), (0x39012b4,"je","0x3901270"),
        (0x39012bb,"je","0x39012e7"), (0x3901307,"mov","r8, qword ptr [rsp]"),
        (0x3901321,"mov","rdx, qword ptr [rbx + rdi*8 + 0x110]"),
        (0x3901329,"mov","qword ptr [rbx + rdi*8 + 0x110], r8"),
        (0x3901389,"call","0x3706690"),
    ]:
        assert (c[site].mnemonic,c[site].op_str) == (op,args), hex(site)
    width = c[0x3d5f7a7].operands[1].imm
    stride = 1 << c[0x3d5f707].operands[1].imm
    assert stride == width*8 == 64
    return width, stride, c[0x3901329].operands[0].mem.disp


width, stride, base = decode(code)
for a in [0x3d5f7a2,0x3d5f7a7,0x39012bb,0x3901329,0x3901389]:
    b = bytearray(code[a].bytes)
    b[-1] ^= 1
    try:
        decode({**code, a: next(md.disasm(bytes(b), a))})
    except AssertionError:
        print("rejected", hex(a))
    else:
        raise AssertionError(a)


def oracle(names):
    # Flatten the ordered slots. A vacant insertion shifts following slots.
    descriptors = {64*i+48: name.encode() for i,name in enumerate(names)}
    slots = {8*i: 2**64-1-i for i in range(len(names))}
    keys, values = [], {}
    for j in range(0, len(slots)*8, width):
        key = descriptors[j//width*stride+48]
        index = 0
        for old in keys:
            n = min(len(key),len(old))
            diff = ((key[:n]>old[:n])-(key[:n]<old[:n])) or len(key)-len(old)
            if diff <= 0:
                break
            index += 1
        if index == len(keys) or diff:
            for k in range(len(keys),index,-1):
                values[base+width*k] = values[base+width*(k-1)]
            keys.insert(index,key)
        values[base+width*index] = slots[j]
    return "".join(f"{k.decode()}={values[base+width*i]}," for i,k in enumerate(keys))


requests, expected = [], []
for n in range(1,6):
    for names in itertools.product(["", "a", "aa", "é", "default"], repeat=n):
        requests.append("ok "+",".join(names))
        expected.append(oracle(names if "default" in names else (*names,"default")))
for n in (11,12,24,150):
    names = [f"k{i}" for i in range(n)]
    names += names[::-1]
    for mode in ("ok","missing"):
        requests.append(mode+" "+",".join(names))
        expected.append(oracle(names+["default"]) if mode=="ok" else "missing")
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
