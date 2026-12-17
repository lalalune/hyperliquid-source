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

caller = 0x3d5ed10
for a in [caller, 0x5d33cb0, 0x5d35930, 0x3d92480, 0x5c409d0, 0x3905a40, 0x5c416e0, 0x5c40870, 0x5c40d00]:
    data = extent(a)
    print("FDE", hex(a), tuple(map(hex, fde[a])), r["sha"](data))
    for i in md.disasm(data, a):
        code[i.address] = i
for lo,hi in [(caller,0x3d5ed40),(0x3d5f0af,0x3d5f0b8),(0x3d5f2a8,0x3d5f2d3),
              (0x3d5f331,0x3d5f339),(0x3d5f441,0x3d5f449),(0x3d5f652,0x3d5f665),
              (0x3d5f6b8,0x3d5f6f4),(0x3d5f875,0x3d5f9aa),(0x3d5fa29,0x3d5faf0),
              (0x3d5fccd,0x3d5fd52),(0x3d5fdec,0x3d5fe7e),(0x3d5ef66,0x3d5efb7),
              (0x5d35930,0x5d35961),(0x5c409d0,0x5c40a27),
              (0x5c416e0,0x5c417d2),(0x5c40870,0x5c4092b)]:
    while lo < hi:
        i = code[lo]
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        lo += i.size
    assert lo == hi, hex(lo)


def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp


def decode(c):
    for site, target in [(0x3d5f2c3,0x5d33cb0),(0x3d5f652,0x5d39590),
                         (0x3d5f882,0x5d35930),(0x3d5fcda,0x5d35930)]:
        assert r["slots"][rip(c[site])] == target
    for site, dest in [(0x3d5f0b2,0x3d5f2a8),(0x3d5f2d1,0x3d5f331),
                       (0x3d5f663,0x3d5f6b8),(0x3d5f6e5,0x3d5f9e2),
                       (0x3d5f909,0x3d5f945),(0x3d5f911,0x3d5fa29)]:
        assert c[site].mnemonic == "je" and c[site].operands[0].imm == dest
    for site, args in [(0x3d5f334,"0x3d5f906"), (0x3d5f906,"rax, rax"),
                       (0x3d5f6b8,"qword ptr [rsp + 0x178], rax"),
                       (0x3d5f8fe,"rax, qword ptr [rsp + 0x178]"),
                       (0x3d5f92f,"rsi, qword ptr [rsp + 0x138]"),
                       (0x3d5faad,"0x5c409d0"),(0x3d5faec,"qword ptr [rcx + 0x30], r12"),
                       (0x5c40a1a,"0x5c416e0"),(0x5c417ad,"0x5c40870"),
                       (0x5c408d6,"0x5c40d00"),
                       (0x5c40905,"rax, qword ptr [rax + rcx*8 + 0x110]"),
                       (0x5c4091b,"qword ptr [r13 + 0x18], rax"),
                       (0x5c40922,"r13, 0x20"),
                       (0x3d5fe0b,"0x3905a40"),(0x3d5efad,"0x3d92480")]:
        assert c[site].op_str == args, hex(site)
    for site in [0x3d5f8a0, 0x3d5fcf0]:
        assert c[site].op_str == "rdi, qword ptr [rbx + 0x20]"
        assert c[site+4].mnemonic == "call" and c[site+4].op_str == "r15"
        assert c[site+17].op_str == "0x3d92480"
    step = c[0x3d5f8a7].operands[1].mem.disp
    assert step == c[0x3d5fcf7].operands[1].mem.disp == 64
    size = c[0x3d5f945].operands[-1].imm
    assert size == c[0x3d5f973].operands[-1].imm == c[0x3d5f97f].operands[-1].imm
    buf = bytearray(size)
    for load, store in [(0x3d5f959,0x3d5f960),(0x3d5f964,0x3d5f96b)]:
        start = c[store].operands[0].mem.disp
        addr = rip(c[load])
        buf[start:start+16] = raw[addr:addr+16]
    return step, buf.decode()


step, null = decode(code)
print("stride", step, "diagnostic", null)
for a in (0x3d5f334,0x3d5f909,0x3d5f8a7,0x3d5fcda,0x3d5f945,0x3d5faec,0x3d5f8fe,0x5c40905,0x5c4091b):
    b = bytearray(code[a].bytes)
    b[-1] ^= 1
    try:
        decode({**code, a: next(md.disasm(bytes(b), a))})
    except (AssertionError, KeyError):
        print("rejected", hex(a))
    else:
        raise AssertionError(a)

requests, expected = [], []
for n, default, db, err, length in itertools.product(
        [0,1,2,5,6,12,33], [0,1], [0,1,2**64-1], [0,1], [0,1,31,257]):
    names = ["default" if default and not i else f"k{i%5}" for i in range(n)]
    options = [100+i for i in range(n)]
    if names and not default:
        names.append("default")
        options.append(900)
    prefix = "N " if n else "P "
    words = {64*i+32:v for i,v in enumerate(options)}
    for offset in range(0,len(words)*64, step):
        prefix += f"{words[offset+32]}/{2*n+2-offset//64} "
    for missing in range(len(names)+1):
        requests.append(f"{n} {default} {db} {err} {missing} {length}")
        if err:
            suffix = "error 77"
        elif missing < len(names):
            suffix = "Received null column family handle from DB."
        elif not db:
            suffix = null
        else:
            path = bytes(255-i%255 for i in range(length))
            tree = dict(zip(names, range(1,len(names)+1)))
            suffix = f"{db} {n+1} {n+2} {path.hex()}"
            suffix += "".join(f" {k}={v}" for k,v in sorted(tree.items()))
        expected.append(prefix+suffix)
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
        actual = output.decode().splitlines()
        assert actual == expected, next(((i,a,b) for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),len(actual))
        print(level, len(expected), "matched", hashlib.sha256(output).hexdigest())
