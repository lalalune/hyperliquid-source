"""Read node as data only. Compile the local Rust probe to objects only."""
import hashlib
import io
import mmap
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without optimization")
packet = Path(__file__).resolve().parent
root = Path(sys.argv[1]) if len(sys.argv) == 2 else Path.cwd()
sha = lambda b: hashlib.sha256(b).hexdigest()
file = (root / "artifacts/node/115/hl-node").open("rb")
node = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
digest = sha(node)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3911 Linux x86-64 node #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(file)


def read(va, size):
    off, = elf.address_offsets(va, size)
    return node[off:off + size]


def words(va, fmt):
    return struct.unpack("<" + fmt, read(va, struct.calcsize("<" + fmt)))


start = 0x47613c0
frame = elf.get_section_by_name(".eh_frame")["sh_addr"]
fde = frame + 0x257ff8
size, cie, disp, length = words(fde, "IIiI")
assert fde + 4 - cie == frame and read(frame + 16, 1) == b"\x1b"
assert (size, fde + 8 + disp, length) == (20, start, 100)
print("FDE", hex(fde), read(fde, size + 4).hex(), hex(start), hex(start + length))
body = read(start, length)
assert sha(body) == "6fdf74b47f0cec9d4f072aee5cb16c1cff237f0771b5c377c4e11d8f7ab73af1"
print("target", sha(body), body.hex())
items = root / "research/work-items"
for name, off, expected in [
    ("RE-002-node115-harness-rematch-01/bodies.bin", 78688, 79),
    ("RE-006-i3911-transport-scope-placement/placed.bin", 10361, 100),
]:
    with (items / name).open("rb") as stream:
        stream.seek(off)
        old = stream.read(length)
    equal = sum(x == y for x, y in zip(old, body))
    assert equal == expected
    if expected == 79:
        assert sha(old) == "44f9d8cbb42b250e3900a7161b99f94bd2458888eb69b72178f42c883a7a0038"
    print(name, off, sha(old), equal, "/100", old.hex())

rela = elf.get_section_by_name(".rela.dyn")
assert rela["sh_entsize"] == 24
rel = {a: v for a, k, v in struct.iter_unpack("<QQq", rela.data()) if k == 8}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def site(va, dest=None, reg=None):
    ins = next(cs.disasm(read(va, 15), va, count=1))
    if reg:
        assert ins.reg_name(ins.operands[0].reg) == reg
    if dest is not None:
        op = ins.operands[-1]
        if op.type == capstone.CS_OP_IMM:
            assert ins.mnemonic in ("call", "jmp")
            value = op.imm
        else:
            assert op.mem.base == capstone.x86.X86_REG_RIP
            value = va + ins.size + op.mem.disp
        assert value == dest
    print(hex(va), ins.bytes.hex(), ins.mnemonic, *([ins.op_str] if ins.op_str else []), *([hex(dest)] if dest else []))


for ins in cs.disasm(body, start):
    site(ins.address)
for va, dest in [
    (0x477387a, 0x4761d30), (0x47628c2, 0x4761430),
    (0x476146d, start), (0x4762aa4, start),
    (0x4762504, 0x7e13ab), (0x4762d22, 0x7e13ab),
    (0x4bd3bb9, 0x90fc29), (0x4bd43ea, 0x90fc29),
]:
    site(va, dest)
key = b"bucket_limit_mult_threshold"
message = b"struct AlertConfig with 1 element"
for k, desc, table in [(0x7e13ab, 0x6496320, 0x6496330), (0x90fc29, 0x64997a8, 0x64978f8)]:
    assert read(k, len(key)) == key
    assert rel[desc] == k + len(key)
    assert read(rel[desc], words(desc + 8, "Q")[0]) == message
    assert words(table, "QQQ") == (0, 16, 8)
    assert rel[table + 24] == 0x5c4f180
    print(hex(k), key, hex(desc), hex(rel[desc]), message, hex(table), "slot +24", hex(rel[table + 24]))
location = 0x64b6f68
assert rel[location] == 0x439f4a
n, line, col = words(location + 8, "QII")
assert (read(rel[location], n), line, col) == (b"net_utils/src/rate_limiter.rs", 131, 20)
print(hex(location), read(rel[location], n), line, col)
for a in (0x59db919, 0x59dbba9):
    site(a)
    site(a + 4, location, "rsi")
    site(a + 11, 0x57d32a0)
for a in (0x57d32b1, 0x57d32b4, 0x57d335b, 0x57d3363, 0x57d3365, 0x57d3420):
    site(a)
site(0x57d335e, 0x50dd140)
site(0x50dd3da, 0x4bd33e0)
site(0x4bd4157, 0x64997a8, "rdx")
site(0x4bd415e, 0x64978f8, "rcx")
site(0x4bd416a)
site(0x4bd416c, 0x47d2d20)
site(0x47d2d41, 0x64df6c8)
site(0x47d2d63, 0x44a7ff)
assert rel[0x64df6c8] == 0x1689420

rust = ["rustup", "run", "1.95.0", "rustc"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())


def compile_probe(src):
    with tempfile.TemporaryDirectory() as d:
        Path(d, "probe.rs").write_bytes(src)
        subprocess.run(rust + ["--crate-type", "lib", "-O", "--target",
                               "x86_64-unknown-linux-gnu", "--emit=obj", "probe.rs"],
                       check=True, cwd=d)
        return Path(d, "probe.o").read_bytes()


class WrongType(ValueError):
    pass


def compare(obj):
    unit = ELFFile(io.BytesIO(obj))
    code = unit.get_section_by_name(".text.invalid_length").data()
    assert len(code) == length
    syms = unit.get_section_by_name(".symtab")

    def linked(name):
        for r in unit.get_section_by_name(".rela" + name).iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            idx = sym["st_shndx"]
            assert sym["st_value"] == 0
            yield (r["r_offset"], r["r_info_type"], r["r_addend"],
                   unit.get_section(idx) if isinstance(idx, int) else None, sym.name)

    refs = list(linked(".text.invalid_length"))
    fields = [(15, 2), (27, 2), (47, 9), (69, 2), (81, 2), (91, 4)]
    assert [(p, k, a) for p, k, a, _, _ in refs] == [(p, k, -4) for p, k in fields]
    masked = set()
    for (p, k, _, sec, sym), va in zip(refs, (0x6496320, 0x6496330, 0x64df6c8, 0x4785e10, 0x44a7ff, 0x4761680)):
        assert code[p:p+4] == bytes(4)
        assert start + p + 4 + struct.unpack_from("<i", body, p)[0] == va
        masked.update(range(p, p+4))
        print(p, k, -4, sym or sec.name, hex(va))
    assert all(x == body[i] for i, x in enumerate(code) if i not in masked)
    print("object", sha(obj), "body", sha(code), code.hex(), "raw", sum(x == y for x,y in zip(code, body)), "/100 outside fields 76/76")
    desc, table, _, adapter, template, sink = [r[3] for r in refs]
    assert b"Display" in refs[2][4].encode() and "custom" in sink.name
    assert adapter.data() == read(0x4785e10, 16)
    assert template.data() == read(0x44a7ff, 31)
    assert desc.data() == read(0x6496320, 16) and table.data() == read(0x6496330, 32)
    (p, k, a, text, _), = linked(desc.name)
    assert (p,k,a) == (0,1,0)
    (p, k, a, method, _), = linked(table.name)
    assert (p,k,a) == (24,1,0)
    print("descriptor", text.data(), "table", table.data().hex(), "adapter", adapter.data().hex())
    if text.data() != message:
        raise WrongType(sha(code))
    print("method", method.data().hex(), "target", read(0x5c4f180,23).hex())
    print("separate writer model", unit.get_section_by_name(".text.forward").data().hex())
    return code


source = (packet / "probe.rs").read_bytes()
print("probe.rs", sha(source))
obj = compile_probe(source)
assert obj == compile_probe(source)
print("identical two builds")
positive = compare(obj)
try:
    compare(compile_probe(source.replace(b"AlertConfig", b"OtherConfig")))
except WrongType as exc:
    assert exc.args == (sha(positive),)
    print("REJECT same-length wrong type despite identical code and table shape")
else:
    raise AssertionError("wrong type accepted")
try:
    site(0x59dbbad, 0x6496320, "rsi")
except AssertionError:
    print("REJECT line as type descriptor")
else:
    raise AssertionError("line incorrectly accepted")
