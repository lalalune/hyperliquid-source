"""RE-001 #3906. Run with Python 3 from the checkout root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack
import subprocess
import sys
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.common.utils import struct_parse
from elftools.common.construct_utils import ULEB128

if not __debug__:
    sys.exit("assertions required")
target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-file-write-lifecycle/lib.rs")
digest = sha256(target.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 node #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(src, sha256(src.read_bytes()).hexdigest())
elf = ELFFile(target.open("rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


def fde(addr, start, size):
    length, delta, offset, span, aug = unpack("<IIiIB", read(addr, 17))
    cie = addr + 4 - delta
    if not (length >= 16 and addr + 8 + offset == start and span == size):
        raise AssertionError()
    if not (read(cie + 4, 5) == bytes(4) + b"\x01"):
        raise AssertionError()
    print(f"FDE {addr:#x} CIE {cie:#x} [{start:#x},{start+span:#x})")
    if aug:
        if not (aug == 4 and read(cie + 9, 10) == b"zPLR\0\x01\x78\x10\x07\x9b"):
            raise AssertionError()
        if not (read(cie + 23, 2) == b"\x1b\x1b"):
            raise AssertionError()
        return addr + 17 + unpack("<i", read(addr + 17, 4))[0]
    if not (read(cie + 9, 8) == b"zR\0\x01\x78\x10\x01\x1b"):
        raise AssertionError()


def cleanup(table, call, pad):
    # Both call-site tables use omitted LPStart/type table and ULEB128 fields.
    if not (table[:3] == b"\xff\xff\x01"):
        raise AssertionError()
    stream = BytesIO(table[3:])
    def number():
        return struct_parse(ULEB128("value"), stream)
    size = number()
    end = stream.tell() + size
    hits = []
    while stream.tell() < end:
        start, length, landing, action = [number() for _ in range(4)]
        if start <= call < start + length:
            hits.append((landing, action))
            print(f"LSDA +{start:#x}..+{start+length:#x} call +{call:#x} pad +{landing:#x} action {action}")
    if not (stream.tell() == end and hits == [(pad, 0)]):
        raise AssertionError("cleanup mismatch")


def decode(data, base):
    ins = {i.address: i for i in md.disasm(data, base)}
    if not (sum(i.size for i in ins.values()) == len(data)):
        raise AssertionError()
    return ins


def show(code, start, end):
    for a, i in code.items():
        if start <= a < end:
            print(f"{a:08x} {i.bytes.hex():18} {i.mnemonic} {i.op_str}".rstrip())


def rip(i):
    if not ("rip" in i.op_str):
        raise AssertionError()
    return i.address + i.size + i.disp


def guard(code):
    branch = code[0x5ca5308]
    if not (branch.mnemonic == "jae" and branch.op_str == "0x5ca52e0"):
        raise AssertionError("unsigned progress guard")


base = 0x5ca5110
lsda = fde(0x13cd658, base, 657)
if not (lsda == 0x3ffee8):
    raise AssertionError()
fde(0xcc31bc, 0x16817e0, 200)
fde(0xcc3104, 0x1680e80, 44)
body = read(base, 657)
w = decode(body, base)
h = decode(read(0x16817e0, 200), 0x16817e0)
show(w, 0x5ca52cf, 0x5ca5310)
show(w, 0x5ca5349, 0x5ca5358)
show(w, 0x5ca536a, base + 657)
show(h, 0x16817e8, 0x1681828)
guard(w)
if not (w[0x5ca5305].op_str == "rcx, rax" and w[0x5ca530a].op_str == "0x5ca5373"):
    raise AssertionError()
if not (w[0x5ca5300].op_str == "0x5ca536a"):
    raise AssertionError()
if not (h[0x16817eb].mnemonic == "jbe"):
    raise AssertionError()
cleanup(read(lsda, 26), 0x5ca5383 - base, 0x5ca538d - base)
plt = decode(read(0x63f0a50, 6), 0x63f0a50)
if not (w[0x5ca539c].op_str == "0x63f0a50"):
    raise AssertionError()
slots = {
    rip(w[0x5ca52cf]): (6, "write"),
    rip(w[0x5ca5393]): (6, "close"),
    rip(plt[0x63f0a50]): (7, "_Unwind_Resume"),
    rip(w[0x5ca5383]): (8, 0x16817e0),
    rip(h[0x1681822]): (8, 0x1680e80),
    rip(w[0x5ca536a]): (8, 0x949bf3),
}
if not (len(slots) == 6 and rip(w[0x5ca534f]) == rip(w[0x5ca5393])):
    raise AssertionError()
symbols = elf.get_section_by_name(".dynsym")
for section in [".rela.dyn", ".rela.plt"]:
    for r in elf.get_section_by_name(section).iter_relocations():
        a = r["r_offset"]
        if a in slots:
            kind, dest = slots.pop(a)
            if not (r["r_info_type"] == kind):
                raise AssertionError()
            if kind == 8:
                if not (r["r_addend"] == dest):
                    raise AssertionError()
            else:
                if not (symbols.get_symbol(r["r_info_sym"]).name == dest):
                    raise AssertionError()
            print(hex(a), "->", hex(dest) if kind == 8 else dest)
if not (not slots):
    raise AssertionError()
message = read(0x949bf3, 28)
if not (unpack("<QB", read(rip(w[0x5ca536a]) + 8, 9)) == (28, 23)):
    raise AssertionError()
if not (message == b"failed to write whole buffer"):
    raise AssertionError()
fmt = b"\x12range start index \xc0\x22 out of range for slice of length \xc0\0"
if not (read(rip(h[0x1681814]), len(fmt)) == fmt):
    raise AssertionError()
print(message, fmt)

bad = bytearray(body)
bad[0x5ca5308 - base] = 0x77  # ja excludes equality
try:
    guard(decode(bytes(bad), base))
except AssertionError as err:
    if not (str(err) == "unsigned progress guard"):
        raise AssertionError()
    print("rejected JAE -> JA (exact count)")
else:
    sys.exit("accepted mutated branch")

obj = Path("work/foundation28.o")
obj.parent.mkdir(exist_ok=True)
cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-type", "lib", "-O",
       "--emit=obj", str(src), "-o", str(obj)]
print(subprocess.check_output(cmd[:2] + ["-V"], text=True).strip())
print(" ".join(cmd))
subprocess.run(cmd, check=True)
rust = ELFFile(obj.open("rb"))
name, = [s.name for s in rust.iter_sections() if s.name.startswith(".text.") and "10write_file" in s.name]
data = rust.get_section_by_name(name).data()
print(name, len(data))
code = decode(data, 0)
show(code, 0x167, 0x179)
show(code, 0x1ab, len(data))
if not (code[0x16f].mnemonic == "jb" and code[0x16f].op_str == "0x1c7"):
    raise AssertionError()
if not (code[0x16a].op_str == "0x1ab"):
    raise AssertionError()
sym = rust.get_section_by_name(".symtab")
refs = {r["r_offset"]: sym.get_symbol(r["r_info_sym"]) for r in
        rust.get_section_by_name(".rela" + name).iter_relocations()}
if not (rust.get_section(refs[0x1ae]["st_shndx"]).data() == message):
    raise AssertionError()
for pos, suffix in [(0x1d9, "16slice_index_fail"), (0x1ec, "close"), (0x1f4, "_Unwind_Resume")]:
    print(hex(pos), refs[pos].name)
    if not (refs[pos].name.endswith(suffix)):
        raise AssertionError()
cleanup(rust.get_section_by_name(".gcc_except_table." + name[6:]).data(), 0x1d7, 0x1e3)
print("PASS bounded comparison")
