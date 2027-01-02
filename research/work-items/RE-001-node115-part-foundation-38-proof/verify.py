"""Run from repository root. Only the independent Rust probe is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 node #115", digest, "capstone", capstone.__version__)
elf = ELFFile(target.open("rb"))


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
# Focused .eh_frame PC-relative signed starts and four-byte lengths.
for fde, start, length in [
    (0xfdf440, 0x5c51d70, 1768), (0xfdf920, 0x5c567c0, 345),
    (0xfdf9c0, 0x5c569e0, 74), (0xfdf9e8, 0x5c56b60, 619),
    (0xfdfa34, 0x5c56dd0, 315), (0xfdfa70, 0x5c56f10, 698),
    (0xfdfabc, 0x5c571d0, 213),
]:
    _, cie, delta, size = struct.unpack("<IIiI", read(fde, 16))
    if not (fde + 4 - cie == 0xca6ed8):
        raise AssertionError()
    if not ((fde + 8 + delta, size) == (start, length)):
        raise AssertionError()
    body = list(md.disasm(read(start, size), start))
    if not (sum(i.size for i in body) == size):
        raise AssertionError()
    ins.update({i.address: i for i in body})
    if start == 0x5c56dd0:
        boundaries = {i.address for i in body}
        for i in body:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                if not (i.operands[0].imm in boundaries):
                    raise AssertionError()
    print(f"FDE {fde:x} {start:x}..{start+size:x} {size} bytes {len(body)} instructions")


def rip(addr):
    i = ins[addr]
    if not (i.operands[-1].mem.base == capstone.x86.X86_REG_RIP):
        raise AssertionError()
    return addr + i.size + i.disp


slots = {0x64e1328: 0x5c56dd0, 0x64ec4f8: 0x9466d0, 0x64ec500: 0x9464d0}
rela = elf.get_section_by_name(".rela.dyn")
if not (rela["sh_entsize"] == 24):
    raise AssertionError()
actual = {a: v for a, kind, v in struct.iter_unpack("<QQq", rela.data())
          if a in slots and kind == 8}
if not (actual == slots):
    raise AssertionError()
for a in (0x5c52055, 0x5c5227b):
    if not (ins[a].mnemonic == "call" and actual[rip(a)] == 0x5c56dd0):
        raise AssertionError()
for a, dest in [(0x5c56bbf, 0x5c567c0), (0x5c56dde, 0x5c567c0),
                (0x5c56e13, 0x5c567c0), (0x5c56e72, 0x5c571d0),
                (0x5c56f56, 0x5c55f50)]:
    if not (ins[a].mnemonic == "call" and ins[a].operands[0].imm == dest):
        raise AssertionError()
for a in (0x5c52055, 0x5c5227b, 0x5c56bbf, 0x5c56dde, 0x5c56e13, 0x5c56f56,
          0x5c567fb, 0x5c567fe, 0x5c568ea, 0x5c56a0f, 0x5c56a13,
          0x5c56df4, 0x5c56e42, 0x5c56e54, 0x5c56e5b, 0x5c56e5e, 0x5c56e61,
          0x5c56e63, 0x5c56e6a, 0x5c56e72, 0x5c56e7c, 0x5c56e80, 0x5c56ead,
          0x5c56eb7, 0x5c56eba, 0x5c56ebc, 0x5c56ebf, 0x5c56ee2,
          0x5c56c5a, 0x5c56d11, 0x5c56d14, 0x5c56d18, 0x5c57215,
          0x5c57247, 0x5c57257, 0x5c57270):
    i = ins[a]
    print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def immediate(a):
    return ins[a].operands[-1].imm


if not ((immediate(0x5c567fb), immediate(0x5c567fe)) == (32, 0x5c568b9)):
    raise AssertionError()
if not (immediate(0x5c568ea) == 0x5c569e0):
    raise AssertionError()
if not ((immediate(0x5c56a0f), immediate(0x5c56a13)) == (32, 0x5c56a29)):
    raise AssertionError()
if not (ins[0x5c56d11].mnemonic == "inc" and ins[0x5c56d14].disp == 16):
    raise AssertionError()
if not ((immediate(0x5c56eba), immediate(0x5c56ee2)) == (0x5c56ee2, 16)):
    raise AssertionError()
if not ((immediate(0x5c56c5a), immediate(0x5c56d18)) == (0x5c56d11, 16)):
    raise AssertionError()
base = rip(0x5c56df4)
first = (-immediate(0x5c56e5b)) & 0xffffffff
count = immediate(0x5c56e5e) + 1
invalid = immediate(0x5c56e61)
if not ((base, first, count, invalid) == (0x946380, 34, 84, 0x5c56ead)):
    raise AssertionError()
table = [invalid] * 256
table[first:first+count] = [base + d for d, in struct.iter_unpack("<i", read(base, count*4))]
simple, unicode_arm = 0x5c56e10, 0x5c56e6c
if not (set(table) == {simple, unicode_arm, invalid}):
    raise AssertionError()
if not (table.index(unicode_arm) == 117 and table.count(unicode_arm) == 1):
    raise AssertionError()
print("simple", [n for n, arm in enumerate(table) if arm == simple], "unicode", 117)
digits = [struct.unpack("<256h", read(actual[rip(a)], 512)) for a in (0x5c57219, 0x5c57220)]
if not (all(all(d[c] >= 0 for c in b"0123456789abcdef") for d in digits)):
    raise AssertionError()
# The probe places four zeroes and a quote after each escape selector.
expected = [(immediate(invalid), 3) if arm == invalid else (0, 8) for arm in table]
expected += [(immediate(0x5c57270), 7) if n < 0 else (0, 8)
             for index in range(4) for n in digits[index % 2]]
# Successful hex4 branches straight back to the run scanner, ignoring its u16.
if not (immediate(0x5c56e7c) == simple):
    raise AssertionError()
expected += [(0, 8)] * 2048
rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libscanner.rlib"
    probe = Path(tmp) / "probe"
    subprocess.run(rust + ["--crate-name=scanner", "--crate-type=rlib",
                           "src/node115-json-string-scanner/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [str(packet / "probe.rs"), "--extern", f"scanner={lib}",
                           "-o", probe], check=True)
    rows = subprocess.check_output([probe], text=True).splitlines()
results = [tuple(map(int, row.split())) for row in rows]
if not (len(results) == len(expected)):
    raise AssertionError()
for index, (got, want) in enumerate(zip(results, expected)):
    if not (got == want):
        raise AssertionError((index, got, want))
print("PASS code/cursor", len(results), "256 escapes + 1024 digit substitutions + 2048 lone surrogates")
# Corrupt the 'n' displacement in a private copy of the actual jump table.
bad = bytearray(read(base, count*4))
struct.pack_into("<i", bad, 4*(110-first), invalid-base)
changed = [base + d for d, in struct.iter_unpack("<i", bad)]
mismatch = [c for c, arm in enumerate(changed, first)
            if (arm == invalid) != (results[c][0] == 12)]
if not (mismatch == [110]):
    raise AssertionError()
print("REJECT mutated LF escape entry, mismatch selectors", mismatch)
