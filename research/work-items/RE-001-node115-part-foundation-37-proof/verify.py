"""RE-001 #3906. Run from repository root. Only the independent Rust probe runs."""
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 node115", digest, "capstone", capstone.__version__)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    segments = [(s["p_vaddr"], s.data()) for s in elf.iter_segments("PT_LOAD")]
    rela = elf.get_section_by_name(".rela.dyn")
    rel = {addr: addend for addr, info, addend in struct.iter_unpack("<QQq", rela.data())
           if info == 8}


def read(va, n):
    for base, data in segments:
        if base <= va and va + n <= base + len(data):
            return data[va-base:va-base+n]
    raise ValueError(hex(va))


def relative(va):
    return va + struct.unpack("<i", read(va, 4))[0]


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
# ELF FDE addresses from work/index/node-115-fde.tsv. Decode actual PC-relative
# starts, ranges and LSDA pointers under the two observed CIE encodings.
for fde, start, size, lsda in [
    (0x1199164, 0x2cf8390, 85, 0x27898c),
    (0x10aecdc, 0x1d77b20, 71, 0x1c72b0),
    (0xfdf984, 0x5c56920, 184, None),
    (0xcc31bc, 0x16817e0, 200, None),
    (0x10b83b4, 0x1daeb80, 242, 0x1ca910),
]:
    cie = fde + 4 - int.from_bytes(read(fde+4, 4), "little")
    if lsda:
        if not (read(cie+8, 11) == bytes.fromhex("017a504c5200017810079b")):
            raise AssertionError()
        if not (read(cie+23, 2) == b"\x1b\x1b"):
            raise AssertionError()
        if not (read(fde+16, 1) == b"\x04" and relative(fde+17) == lsda):
            raise AssertionError()
    else:
        if not (read(cie+8, 9) == bytes.fromhex("017a5200017810011b")):
            raise AssertionError()
    if not (relative(fde+8) == start and int.from_bytes(read(fde+12, 4), "little") == size):
        raise AssertionError()
    body = read(start, size)
    decoded = {i.address: i for i in md.disasm(body, start)}
    if not (sum(i.size for i in decoded.values()) == size):
        raise AssertionError()
    for i in decoded.values():
        if i.mnemonic.startswith("j") and i.operands[0].type == capstone.CS_OP_IMM:
            if not (i.operands[0].imm in decoded):
                raise AssertionError()
    ins.update(decoded)
    print(f"FDE {fde:x} [{start:x},{start+size:x}) {len(decoded)} insns", hashlib.sha256(body).hexdigest())


def landing(table, base, call, pad):
    # Only the single-byte ULEB subset occurs in these two call-site tables.
    if not (table[:2] in (b"\xff\xff", b"\xff\x9b")):
        raise AssertionError()
    pos = 2 if table[1] == 255 else 3
    if not (table[pos] == 1):
        raise AssertionError()
    rows = table[pos+2:pos+2+table[pos+1]]
    if not (len(rows) == table[pos+1] and max(rows) < 128):
        raise AssertionError()
    hits = [(base+lp, action) for off, length, lp, action in struct.iter_unpack("4B", rows)
            if base+off <= call and call+ins[call].size <= base+off+length]
    if not (hits == [(pad, 0)] and pad in ins):
        raise AssertionError()


def strict_bound(code):
    i = next(md.disasm(code, 0x5c56931))
    if not (i.mnemonic == "ja" and i.operands[0].imm == 0x5c569a9):
        raise AssertionError()


def reject(check, data, offset, value):
    bad = bytearray(data)
    bad[offset] = value
    try:
        check(bad)
    except AssertionError:
        print(f"rejected byte +{offset} {data[offset]:02x}->{value:02x}")
        return
    raise AssertionError("mutation accepted")


def tagged(code):
    decoded = [(i.mnemonic, i.op_str) for i in md.disasm(code, 0x1daeb8b)]
    if not (decoded == [
        ("test", "rax, rax"), ("je", "0x1daebff"), ("cmp", "eax, 1"),
        ("jne", "0x1daec1f"), ("mov", "rax, qword ptr [rdi + 8]"),
        ("mov", "ecx, eax"), ("and", "ecx, 3"), ("lea", "edx, [rcx - 2]"),
        ("cmp", "edx, 2"), ("jb", "0x1daec1f"), ("test", "rcx, rcx"),
        ("je", "0x1daec1f"), ("lea", "rbx, [rax - 1]"),
    ]):
        raise AssertionError()


dispatch = read(0x1daeb8b, 0x1daebb3 - 0x1daeb8b)
tagged(dispatch)
reject(tagged, dispatch, 0x1daeba1 - 0x1daeb8b, 1)  # mask 3 -> 1
strict_bound(read(0x5c56931, 2))
reject(strict_bound, read(0x5c56931, 2), 0, 0x73)  # ja -> jae
for addr, base, call, pad, index in [
    (0x1c72b0, 0x1d77b20, 0x1d77b36, 0x1d77b4e, 7),
    (0x27898c, 0x2cf8390, 0x2cf83a4, 0x2cf83ca, 6),
]:
    table = read(addr, 21 if index == 7 else 12)
    print(f"LSDA {addr:x} {table.hex()} call {call:x} cleanup {pad:x}")
    def check(data):
        landing(data, base, call, pad)
    check(table)
    reject(check, table, index, 0)

for site, dest in [(0x2cf83a4, 0x1d77b20), (0x1d77b36, 0x5c56920),
                   (0x1d77b54, 0x1daeb80), (0x1d77b5c, 0x63f0a50), (0x2cf83e0, 0x63f0a50)]:
    if not (ins[site].mnemonic == "call" and ins[site].operands[0].imm == dest):
        raise AssertionError()


def rip(site):
    i = ins[site]
    if not (i.operands[-1].mem.base == capstone.x86.X86_REG_RIP):
        raise AssertionError()
    return site + i.size + i.disp


for site, dest in [(0x5c569b8, 0x16817e0), (0x168187d, 0x1689420),
                   (0x16818a2, 0x1680e80), (0x1daec19, 0x635de30), (0x2cf83d7, 0x635de30)]:
    if not (rel[rip(site)] == dest):
        raise AssertionError()
    print(f"{site:x} -> RELATIVE {rip(site):x} -> {dest:x}")

for lo, hi in [(0x2cf8397, 0x2cf83a9), (0x1d77b27, 0x1d77b3b),
               (0x5c56928, 0x5c56933), (0x5c569a9, 0x5c569be),
               (0x16817e8, 0x16817ed), (0x1681828, 0x168182d), (0x168186d, 0x16818a8),
               (0x1d77b4e, 0x1d77b61), (0x1daeb88, 0x1daebb7),
               (0x1daebff, 0x1daec0e), (0x1daec19, 0x1daec1f), (0x2cf83ca, 0x2cf83e5)]:
    for va, i in ins.items():
        if lo <= va < hi:
            print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

loc = rip(0x5c569a9)
length, line, col = struct.unpack("<QII", read(loc+8, 16))
if not (read(rel[loc], length).endswith(b"/serde_json/src/read.rs") and (line, col) == (422, 69)):
    raise AssertionError()
fmt = read(rip(0x1681894), 55)
if not (fmt[0] == 16 and fmt[17:19] == b"\xc0\x22" and fmt[53:] == b"\xc0\x00"):
    raise AssertionError()
template = fmt[1:17].decode() + "{}" + fmt[19:53].decode() + "{}"
print("read.rs", line, col, fmt.hex())
expected = [template.format(c, n) for n, c in [(0, 1), (1, 2), (12, 2**64-1)]]
rust = ["rustc", "+1.95.0", "--edition=2024", "-O", "-Cpanic=unwind"]
print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = tmp + "/libnode115_json_error_position.rlib"
    subprocess.run(rust + ["--crate-name=node115_json_error_position", "--crate-type=rlib",
                           "src/node115-json-error-position/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [packet/"probe.rs", "--extern", "node115_json_error_position="+lib,
                           "-o", tmp+"/probe"], check=True)
    actual = subprocess.check_output([tmp+"/probe"], text=True).splitlines()
    if not (actual == expected):
        raise AssertionError((actual, expected))
    print(*actual, sep="\n")
