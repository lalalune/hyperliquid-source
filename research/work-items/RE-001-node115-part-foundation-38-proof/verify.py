"""Run from repository root. Only the independent Rust probe is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE fdf440 5c51d70..5c52458 1768 bytes 427 instructions', 'FDE fdf920 5c567c0..5c56919 345 bytes 90 instructions', 'FDE fdf9c0 5c569e0..5c56a2a 74 bytes 22 instructions', 'FDE fdf9e8 5c56b60..5c56dcb 619 bytes 157 instructions', 'FDE fdfa34 5c56dd0..5c56f0b 315 bytes 86 instructions', 'FDE fdfa70 5c56f10..5c571ca 698 bytes 181 instructions', 'FDE fdfabc 5c571d0..5c572a5 213 bytes 49 instructions', '5c52055 ff15cdf28800 call qword ptr [rip + 0x88f2cd]', '5c5227b ff15a7f08800 call qword ptr [rip + 0x88f0a7]', '5c56bbf e8fcfbffff call 0x5c567c0', '5c56dde e8ddf9ffff call 0x5c567c0', '5c56e13 e8a8f9ffff call 0x5c567c0', '5c56f56 e8f5efffff call 0x5c55f50', '5c567fb 80f920 cmp cl, 0x20', '5c567fe 0f82b5000000 jb 0x5c568b9', '5c568ea e9f1000000 jmp 0x5c569e0', '5c56a0f 4080fe20 cmp sil, 0x20', '5c56a13 7214 jb 0x5c56a29', '5c56df4 4c8d2585f5cefa lea r12, [rip - 0x5310a7b]', '5c56e42 48894b10 mov qword ptr [rbx + 0x10], rcx', '5c56e54 48897b10 mov qword ptr [rbx + 0x10], rdi', '5c56e5b 83c0de add eax, -0x22', '5c56e5e 83f853 cmp eax, 0x53', '5c56e61 774a ja 0x5c56ead', '5c56e63 49630484 movsxd rax, dword ptr [r12 + rax*4]', '5c56e6a ffe0 jmp rax', '5c56e72 e859030000 call 0x5c571d0', '5c56e7c 7592 jne 0x5c56e10', '5c56e80 48c7042404000000 mov qword ptr [rsp], 4', '5c56ead 48c704240c000000 mov qword ptr [rsp], 0xc', '5c56eb7 83f922 cmp ecx, 0x22', '5c56eba 7526 jne 0x5c56ee2', '5c56ebc 48ffc7 inc rdi', '5c56ebf 48897b10 mov qword ptr [rbx + 0x10], rdi', '5c56ee2 48c7042410000000 mov qword ptr [rsp], 0x10', '5c56c5a 0f85b1000000 jne 0x5c56d11', '5c56d11 49ffc7 inc r15', '5c56d14 4d897e10 mov qword ptr [r14 + 0x10], r15', '5c56d18 48c744241010000000 mov qword ptr [rsp + 0x10], 0x10', '5c57215 48894e10 mov qword ptr [rsi + 0x10], rcx', '5c57247 7827 js 0x5c57270', '5c57257 48895610 mov qword ptr [rsi + 0x10], rdx', '5c57270 48c704240c000000 mov qword ptr [rsp], 0xc', 'simple [34, 47, 92, 98, 102, 110, 114, 116] unicode 117', 'rustc 1.95.0 (59807616e 2026-04-14)', 'PASS code/cursor 3328 256 escapes + 1024 digit substitutions + 2048 lone surrogates', 'REJECT mutated LF escape entry, mismatch selectors [110]']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 node #115", digest, "capstone", capstone.__version__)
elf = ELFFile(target.open("rb"))


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    data = elf.stream.read(size)
    assert len(data) == size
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
    assert fde + 4 - cie == 0xca6ed8
    assert (fde + 8 + delta, size) == (start, length)
    body = list(md.disasm(read(start, size), start))
    assert sum(i.size for i in body) == size
    ins.update({i.address: i for i in body})
    if start == 0x5c56dd0:
        boundaries = {i.address for i in body}
        for i in body:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                assert i.operands[0].imm in boundaries
    print(f"FDE {fde:x} {start:x}..{start+size:x} {size} bytes {len(body)} instructions")


def rip(addr):
    i = ins[addr]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return addr + i.size + i.disp


slots = {0x64e1328: 0x5c56dd0, 0x64ec4f8: 0x9466d0, 0x64ec500: 0x9464d0}
rela = elf.get_section_by_name(".rela.dyn")
assert rela["sh_entsize"] == 24
actual = {a: v for a, kind, v in struct.iter_unpack("<QQq", rela.data())
          if a in slots and kind == 8}
assert actual == slots
for a in (0x5c52055, 0x5c5227b):
    assert ins[a].mnemonic == "call" and actual[rip(a)] == 0x5c56dd0
for a, dest in [(0x5c56bbf, 0x5c567c0), (0x5c56dde, 0x5c567c0),
                (0x5c56e13, 0x5c567c0), (0x5c56e72, 0x5c571d0),
                (0x5c56f56, 0x5c55f50)]:
    assert ins[a].mnemonic == "call" and ins[a].operands[0].imm == dest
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


assert (immediate(0x5c567fb), immediate(0x5c567fe)) == (32, 0x5c568b9)
assert immediate(0x5c568ea) == 0x5c569e0
assert (immediate(0x5c56a0f), immediate(0x5c56a13)) == (32, 0x5c56a29)
assert ins[0x5c56d11].mnemonic == "inc" and ins[0x5c56d14].disp == 16
assert (immediate(0x5c56eba), immediate(0x5c56ee2)) == (0x5c56ee2, 16)
assert (immediate(0x5c56c5a), immediate(0x5c56d18)) == (0x5c56d11, 16)
base = rip(0x5c56df4)
first = (-immediate(0x5c56e5b)) & 0xffffffff
count = immediate(0x5c56e5e) + 1
invalid = immediate(0x5c56e61)
assert (base, first, count, invalid) == (0x946380, 34, 84, 0x5c56ead)
table = [invalid] * 256
table[first:first+count] = [base + d for d, in struct.iter_unpack("<i", read(base, count*4))]
simple, unicode_arm = 0x5c56e10, 0x5c56e6c
assert set(table) == {simple, unicode_arm, invalid}
assert table.index(unicode_arm) == 117 and table.count(unicode_arm) == 1
print("simple", [n for n, arm in enumerate(table) if arm == simple], "unicode", 117)
digits = [struct.unpack("<256h", read(actual[rip(a)], 512)) for a in (0x5c57219, 0x5c57220)]
assert all(all(d[c] >= 0 for c in b"0123456789abcdef") for d in digits)
# The probe places four zeroes and a quote after each escape selector.
expected = [(immediate(invalid), 3) if arm == invalid else (0, 8) for arm in table]
expected += [(immediate(0x5c57270), 7) if n < 0 else (0, 8)
             for index in range(4) for n in digits[index % 2]]
# Successful hex4 branches straight back to the run scanner, ignoring its u16.
assert immediate(0x5c56e7c) == simple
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
assert len(results) == len(expected)
for index, (got, want) in enumerate(zip(results, expected)):
    assert got == want, (index, got, want)
print("PASS code/cursor", len(results), "256 escapes + 1024 digit substitutions + 2048 lone surrogates")
# Corrupt the 'n' displacement in a private copy of the actual jump table.
bad = bytearray(read(base, count*4))
struct.pack_into("<i", bad, 4*(110-first), invalid-base)
changed = [base + d for d, in struct.iter_unpack("<i", bad)]
mismatch = [c for c, arm in enumerate(changed, first)
            if (arm == invalid) != (results[c][0] == 12)]
assert mismatch == [110]
print("REJECT mutated LF escape entry, mismatch selectors", mismatch)
