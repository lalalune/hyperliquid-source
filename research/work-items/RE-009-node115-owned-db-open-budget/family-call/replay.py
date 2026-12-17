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
for a, spans in [
    (0x3d5ed10, [(0x3d5f21d, 0x3d5f2a8), (0x3d5f339, 0x3d5f6f4),
                 (0x3d5f9e2, 0x3d5fa29)]),
    (0x5d39590, [(0x5d39590, 0x5d3963c), (0x5d39692, 0x5d3969a),
                 (0x5d3972f, 0x5d397ba)]),
]:
    data = extent(a)
    print("FDE", hex(a), tuple(map(hex, fde[a])), r["sha"](data))
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    for lo, hi in spans:
        assert sum(i.size for i in ins if lo <= i.address < hi) == hi-lo
        for i in ins:
            if lo <= i.address < hi:
                code[i.address] = i
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(i):
    return i.address+i.size+i.operands[-1].mem.disp


slot = rip(code[0x3d5f652])
assert r["slots"][slot] == 0x5d39590
print("RELATIVE", hex(slot), hex(r["slots"][slot]))
for line in r["output"]("readelf", "-Wr", r["node"]).splitlines():
    if line.startswith(f"{rip(code[0x3d5f475]):016x} "):
        assert "memset@GLIBC" in line
        print(line.rstrip())
        break
else:
    raise AssertionError("memset")
for site, ops in [
    (0x3d5f470, "esi, esi"), (0x3d5f472, "rdx, rbx"),
    (0x3d5f614, "r15d, dword ptr [rsp + 0x30]"),
    (0x3d5f619, "r9, qword ptr [rsp + 0x18]"),
    (0x3d5f640, "edx, r15d"), (0x3d5f643, "rcx, qword ptr [rsp + 0x10]"),
    (0x3d5f648, "r8, qword ptr [rsp + 0x40]"),
    (0x5d39596, "rax, edx"), (0x5d395f5, "rbx, r8"), (0x5d395f8, "r12, rcx"),
    (0x5d39620, "rsi, qword ptr [rbx]"), (0x5d3962b, "rsi, qword ptr [r12]"),
    (0x5d3979e, "qword ptr [rcx + rbx*8], rax"),
    (0x3d5f658, "r12, qword ptr [rsp + 0x140]"), (0x3d5f660, "r12, r12"),
    (0x3d5f6e0, "qword ptr [rdi + rax], 0"),
]:
    assert code[site].op_str == ops, (hex(site), code[site].op_str)


def decode(c):
    def imm(a):
        return c[a].operands[-1].imm

    def disp(a):
        return c[a].operands[-1].mem.disp

    for a, dest in [(0x3d5f663, 0x3d5f6b8), (0x3d5f6e5, 0x3d5f9e2)]:
        assert c[a].mnemonic == "je" and imm(a) == dest
    width = imm(0x3d5f6eb)
    assert width == imm(0x5d39692) == imm(0x5d39696) == 8
    assert imm(0x3d5f270) == imm(0x3d5f4a9) == 16
    # Compare address sequences of packed loads, unrolled tail and scalar loads.
    for base, packed, tail, unrolled, scalar, step, advance in [
        (0x3d5f34e, [0x3d5f365, 0x3d5f360, 0x3d5f371, 0x3d5f36d],
         0x3d5f3e7, [0x3d5f3f0, 0x3d5f3f8, 0x3d5f401, 0x3d5f40a],
         0, imm(0x3d5f3cb)*c[0x3d5f3c0].operands[1].mem.scale, 0x3d5f386),
        (0x3d5f52d, [0x3d5f545, 0x3d5f540, 0x3d5f554, 0x3d5f550],
         0x3d5f5cc, [0x3d5f5e0, 0x3d5f5eb, 0x3d5f5f4, 0x3d5f5fd],
         imm(0x3d5f594), imm(0x3d5f5ab), 0x3d5f569),
    ]:
        offsets = [disp(base)+disp(i) for i in packed]
        assert offsets == [imm(tail)+disp(i) for i in unrolled]
        assert offsets == [scalar+j*step for j in range(4)]
        assert imm(advance) == 4*step
        yield step, scalar

    msg = bytearray(imm(0x3d5f9e2))
    for a, b in [(0x3d5f9f9, 0x3d5fa00), (0x3d5fa04, 0x3d5fa0b), (0x3d5fa0f, 0x3d5fa16)]:
        start = c[b].operands[0].mem.disp
        ptr = rip(c[a])
        msg[start:start+16] = raw[ptr:ptr+16]
    yield msg.decode()


names, options, diagnostic = decode(code)
print(names, options, diagnostic)
for a in (0x3d5f594, 0x3d5f5ab, 0x3d5f386, 0x3d5f6eb, 0x3d5f663, 0x3d5f6e5):
    b = bytearray(code[a].bytes)
    b[-1] ^= 1
    try:
        list(decode({**code, a: next(md.disasm(bytes(b), a))}))
    except AssertionError:
        print("rejected", hex(a))
    else:
        raise AssertionError(a)

requests, expected = [], []
for n in [*range(36), 63, 64, 65, 129]:
    strings = {16*i: f"f{i}" if i else "default" for i in range(n)}
    native = {64*i+32: 5000+3*i for i in range(n)}
    prefix = f"{n} " + "".join(
        f"{strings[names[0]*i+names[1]]}/{native[options[0]*i+options[1]]}/0 "
        for i in range(n))
    for fail in (0, 1):
        for missing in range(n+1):
            requests.append(f"{n} {fail} {missing}")
            suffix = "error 42" if fail else diagnostic if missing < n else f"99 {list(range(100, 100+n))}"
            expected.append(prefix+suffix if n else "plain")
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
