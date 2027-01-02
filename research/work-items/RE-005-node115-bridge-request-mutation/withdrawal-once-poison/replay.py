"""Static RE-005 #3917 withdrawal Once poison edge and Rust std placement."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")


def run(*args):
    return subprocess.check_output(args)


def sha(data):
    return hashlib.sha256(data).hexdigest()


image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 #115", sha(image), sys.version.split()[0], elftools.__version__)
print(run("rustc", "+1.95.0", "-V").decode().strip(), run("ar", "--version").splitlines()[0].decode())
target = ELFFile(io.BytesIO(image))
libdir = Path(run("rustc", "+1.95.0", "--print", "target-libdir").decode().strip())
lib, = sorted(libdir.glob("libstd-*.rlib"))
member, = [m for m in run("ar", "t", lib).decode().splitlines() if m.endswith("cgu.0.rcgu.o")]
raw = run("ar", "p", lib, member)
print(lib.name, sha(lib.read_bytes()), member, sha(raw))
obj = ELFFile(io.BytesIO(raw))
code, = [s.name for s in obj.iter_sections() if s.name.startswith(".text.") and s.name.endswith("4Once4call")]
table = code.replace(".text.", ".rodata.")
exception = ".gcc_except_table." + code.split(".")[-1]
base, jump, lsda = 0x5c87d50, 0x947eac, 0x3ff368


def read(va, n):
    off, = target.address_offsets(va, n)
    return image[off:off+n]


def word(b, pos):
    return struct.unpack_from("<i", b, pos)[0]


def edge(va, prefix, dest):
    b = read(va, len(prefix)+4)
    assert b[:-4] == prefix and va + len(b) + word(b, len(prefix)) == dest
    print(hex(va), b.hex(), hex(dest))


edge(0x44d853e, b"\x48\x8d\x3d", 0x64f01d8)
assert read(0x44d8558, 5).hex() == "be01000000"
edge(0x44d855d, b"\xff\x15", 0x64df9f0)
edge(0x63f0a50, b"\xff\x25", 0x64ee178)
slots = {}
for name in (".rela.dyn", ".rela.plt"):
    rel = target.get_section_by_name(name)
    syms = target.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        va = r["r_offset"]
        if va in (0x64df9f0, 0x64df6b8, 0x64e06b8, 0x64dffc8, 0x64ee178, 0x63fe270, 0x64dffd0):
            slots[va] = (r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name, r["r_addend"])
assert slots == {0x63fe270: (8, "", 0x155fd80), 0x64dffd0: (8, "", 0x5c9d1a0),
                 0x64df9f0: (8, "", base), 0x64df6b8: (8, "", 0x1680e80),
                 0x64e06b8: (6, "syscall", 0), 0x64dffc8: (6, "__errno_location", 0),
                 0x64ee178: (7, "_Unwind_Resume", 0)}
print({hex(k): v for k, v in slots.items()})
fde = 0x13ccad4
frame = read(fde, 52)
print(hex(fde), frame.hex())
assert fde + 8 + word(frame, 8) == base and word(frame, 12) == 540
assert frame[16] == 4 and fde + 17 + word(frame, 17) == lsda
assert fde + 4 - word(frame, 4) == 0x103d604 and read(0x103d604+23, 2) == b"\x1b\x1b"


def data(name):
    return obj.get_section_by_name(name).data()


def check(fault=None):
    def report(*args):
        if not fault:
            print(*args)

    force = read(0x44d8558, 5)
    callback = read(0x155fd97, 13)
    report("force", force.hex(), "callback", callback.hex())
    if fault == "force":
        force = bytes.fromhex("be00000000")
    assert force.hex() == "be01000000"
    assert callback.hex() == "807e0401742b488d7c2408ff13"
    slot = 0x63fe250 + (24 if fault == "callback" else 32)
    assert slots.get(slot) == (8, "", 0x155fd80)
    for name, address, length in [(code, base, 540), (table, jump, 16)]:
        buf = bytearray(data(name))
        goal = read(address, length)
        assert len(buf) == length
        report(name, buf.hex(), hex(address), goal.hex())
        report("raw equal", sum(x == y for x, y in zip(buf, goal)), "/", length)
        rel = obj.get_section_by_name(".rela" + name)
        assert rel.num_relocations() == (10 if name == code else 4)
        syms = obj.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            key = sym.name or obj.get_section(sym["st_shndx"]).name
            assert sym["st_value"] == 0
            if key.startswith(".rodata..Lanon"):
                literal = data(key)
                report("diagnostic", hex(0x949565), literal.hex())
                assert literal == read(0x949565, len(literal)) and len(literal) == 42
                key = "diagnostic"
            if key.endswith("9panic_fmt"):
                key = "panic_fmt"
            kind, dest = {"syscall": (9, 0x64e06b8), "__errno_location": (9, 0x64dffc8),
                          "panic_fmt": (9, 0x64df6b8), "_Unwind_Resume": (4, 0x63f0a50),
                          table: (2, jump), code: (2, base), "diagnostic": (2, 0x949565)}[key]
            pos, add = r["r_offset"], r["r_addend"]
            assert r["r_info_type"] == kind
            if fault == "state" and name == table and pos == 8:
                add += 1
            if fault == "wake" and pos == 0x210:
                dest = 0x64dffc8
            report(hex(pos), key, kind, add, hex(dest))
            struct.pack_into("<i", buf, pos, dest + add - address - pos)
        if fault == "poison" and name == code:
            buf[0x1f0] ^= 1
        assert buf == goal
        report("placed", length, "/", length, sha(buf))
        if name == table:
            report("states", [hex(jump + word(buf, i)) for i in range(0, 16, 4)])
    b = bytearray(data(exception))
    report(exception, b.hex(), hex(lsda), read(lsda, 24).hex())
    assert len(b) == 24 and obj.get_section_by_name(".rela" + exception) is None
    if fault == "landing":
        b[12] ^= 1
    assert b == read(lsda, 24)
    assert b.hex() == "ffff011100e8010000e8010fec0300f701a5020000000000"


edge(0x44d8545, b"\x48\x8d\x0d", 0x63fe250)
edge(0x155fdc8, b"\xff\x15", 0x64dffd0)
check()
for fault in ("force", "callback", "state", "wake", "poison", "landing"):
    try:
        check(fault)
    except AssertionError:
        print("rejected", fault)
    else:
        raise ValueError(fault)
