"""MIT. Compare #115's panic argument formatter with an independent Rust writer."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as trace:
    p = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(trace.getvalue().splitlines()[0])
read, show, check = p["read"], p["show"], p["check"]
body = p["frame"](0x13c8a0c, 0x5bdbf30, 4239, 0x3fcd00)
show(body, 0x5bdbf94, 0x5bdbfaa)
show(body, 0x5bdcc90, 0x5bdccba)
show(body, 0x5bdce0f, 0x5bdce11)
check(body, 0x5bdbfa2, "test al, al")
check(body, 0x5bdbfa4, "jne 0x5bdcc90")
check(body, 0x5bdcca5, "lea rdx, [rsp + 7]")
check(body, 0x5bdccaa, "mov esi, 0x37")
check(body, 0x5bdccb5, "jmp 0x5bdce0f")
assert body[0x5bdce0f].mnemonic == "ud2"


def addr(pc, op):
    i = body[pc]
    assert i.mnemonic == op and "rip" in i.op_str
    return pc + i.size + i.disp


msg, vt, loc = [addr(a, "lea") for a in (0x5bdcc90, 0x5bdcc97, 0x5bdcc9e)]
assert (msg, vt, loc) == (0x941cc0, 0x64befe0, 0x64befc8)
expected = {addr(0x5bdbf9c, "call"): 0x5bd7df0, addr(0x5bdccaf, "call"): 0x1680c30,
            loc: 0x4313e9, vt+24: 0x5bdbc10}
rel = p["elf"].get_section_by_name(".rela.dyn").data()
rows = [(a, t, v) for a, t, v in struct.iter_unpack("<QQq", rel)
        if a in expected or loc <= a < vt+32]
assert sorted(rows) == sorted((a, 8, v) for a, v in expected.items())
for row in rows:
    print("RELA", *map(hex, row))
assert read(msg, 55) == b"a Display implementation returned an error unexpectedly"
assert struct.unpack("<QII", read(loc+8, 16)) == (75, 2916, 14)
assert read(expected[loc], 75).endswith(b"/library/alloc/src/string.rs")
assert struct.unpack("<QQQ", read(vt, 24)) == (0, 0, 1)
for a, n in [(msg, 55), (loc, 56), (expected[loc], 75), (0xfd9808, 20)]:
    print(hex(a), read(a, n).hex())
start = expected[vt+24]
length, cie, delta, size, aug = struct.unpack("<IIiIB", read(0xfd9808, 17))
assert (length, 0xfd980c-cie, 0xfd9810+delta, size, aug) == (16, 0xca6ed8, start, 25, 0)
target = read(start, size)
show({i.address: i for i in p["decoder"].disasm(target, start)})
print("target", hashlib.sha256(target).hexdigest())
rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rust[:2]+["--version"], text=True).strip())
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp)/"test"
    subprocess.run(rust+["--test", "writer.rs", "-o", exe], cwd=here, check=True)
    subprocess.run([exe], stdout=subprocess.PIPE, check=True)
    print("debug_contract passed")
    builds = []
    for _ in range(2):
        obj = Path(tmp)/"writer.o"
        subprocess.run(rust+["--crate-type=lib", "--emit=obj", "writer.rs", "-o", obj],
                       cwd=here, check=True)
        builds.append(obj.read_bytes())
assert builds[0] == builds[1]
elf = ELFFile(io.BytesIO(builds[0]))
section = elf.get_section_by_name(".text.report")
raw = section.data()
rels = elf.get_section_by_name(".rela.text.report")
r, = rels.iter_relocations()
sym = elf.get_section(rels["sh_link"]).get_symbol(r["r_info_sym"])
data = elf.get_section(sym["st_shndx"]).data()
off = r["r_offset"]
assert (off, r["r_info_type"], r["r_addend"], sym["st_value"]) == (14, 2, -4, 0)
dest = start+off+4+struct.unpack_from("<i", target, off)[0]
print("source", raw.hex(), hashlib.sha256(raw).hexdigest())
print("PC32", off, -4, hex(dest), data.hex(), read(dest, 5).hex())


def compare(code, literal, address):
    assert address == 0x941c94 and literal == read(address, 5) == b"Error"
    assert code[off:off+4] == bytes(4)
    disp = struct.pack("<i", address+r["r_addend"]-(start+off))
    assert code[:off]+disp+code[off+4:] == target


compare(raw, data, dest)
print("raw", sum(a == b for a, b in zip(raw, target)), "/25 resolved 25/25 data 5/5")
p["reject"]("slot", compare, raw[:10]+b"\x20"+raw[11:], data, dest)
p["reject"]("literal", compare, raw, b"error", dest)
p["reject"]("address", compare, raw, data, dest+1)
p["reject"]("extent", compare, raw[:-1], data, dest)
