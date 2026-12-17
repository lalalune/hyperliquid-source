"""Static ELF comparison for RE-011 #3922. Run from repo root."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).parent
crate = Path("src/node115-raw-response-translation")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #3922 node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
f = target.open("rb")
elf = ELFFile(f)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    f.seek(next(elf.address_offsets(va)))
    return f.read(size)


ins = {}
for start, end, record, cie in [
    (0x1700bd0, 0x1700d8d, 0x1077a38, 0x103d604),
    (0x1707010, 0x17077b2, 0x10784fc, 0x103d604),
    (0x17006b0, 0x17009b7, 0xcc8bbc, 0xca6ed8),
    (0x1700040, 0x17001c7, 0xcc8b04, 0xca6ed8),
]:
    _, back, delta, size = struct.unpack("<IIiI", read(record, 16))
    assert record + 4 - back == cie and record + 8 + delta == start and start + size == end
    body = read(start, size)
    decoded = list(md.disasm(body, start))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print("FDE", hex(record), hex(start), size, hashlib.sha256(body).hexdigest())


def operand(addr, op):
    i = ins[addr]
    assert i.mnemonic == op and i.operands[-1].type == cs.CS_OP_IMM
    return i.operands[-1].imm


def rip(addr):
    i = ins[addr]
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP
    return addr + i.size + mem.disp


for addr, op, dest in [
    (0x1700c1f, "call", 0x1707010), (0x1707092, "cmp", 123),
    (0x1707095, "jne", 0x1707672), (0x1707681, "call", 0x17006b0),
    (0x1707686, "jmp", 0x1707628), (0x170762e, "call", 0x173ed60),
    (0x17006de, "cmp", 32), (0x17006e1, "ja", 0x1700790),
    (0x1700790, "cmp", 34), (0x17007c6, "cmp", 2), (0x17007d0, "je", 0x17009a6),
    (0x17008ea, "cmp", 45), (0x170090d, "call", 0x1700040),
    (0x1700952, "add", 208), (0x1700956, "cmp", 10), (0x170095a, "jae", 0x1700988),
    (0x1700975, "call", 0x1700040), (0x1700996, "call", 0x16ffc80),
    (0x17008e0, "call", 0x17009c0), (0x1700939, "mov", 10),
    (0x1700785, "mov", 0), (0x1700863, "mov", 256), (0x17008c3, "mov", 7),
    (0x17007e5, "mov", 5), (0x170093d, "jmp", 0x17008c7),
]:
    assert operand(addr, op) == dest, hex(addr)
    i = ins[addr]
    print(f"{addr:x} {i.mnemonic} {i.op_str}")

rela = elf.get_section_by_name(".rela.dyn").data()
for addr, dest in [(0x17007c0, 0x5c56b60), (0x17008ca, 0x5c54bd0), (0x170094a, 0x5c50d80)]:
    slot = rip(addr)
    off = rela.find(struct.pack("<QQq", slot, 8, dest))
    assert ins[addr].mnemonic == "call" and off >= 0 and off % 24 == 0
    print(hex(addr), "RELATIVE", hex(slot), "->", hex(dest))

table = rip(0x17006e7)
assert table == 0x47dfc4 and ins[0x17006da].op_str.endswith("- 0x5b]")
assert [ins[a].mnemonic for a in (0x17006ee, 0x17006f2, 0x17006f5)] == ["movsxd", "add", "jmp"]
entries = [table + x for x in struct.unpack("<33i", read(table, 132))]
routes = {i + 91: v for i, v in enumerate(entries) if v != 0x1700952}
assert routes == {91: 0x1700936, 102: 0x17006f8, 110: 0x170086b, 116: 0x17007f7, 123: 0x170092d}
words = {}
for b, end, kind in [(102, 0x1700782, "Bool(false)"), (110, 0x17008c0, "Null"),
                     (116, 0x1700860, "Bool(true)")]:
    block = [i for a, i in ins.items() if routes[b] <= a < end]
    letters = [operand(i.address, "cmp") for i in block if i.mnemonic == "cmp" and not i.op_str.endswith("r9")]
    assert sum(i.mnemonic == "jae" and operand(i.address, "jae") == 0x17008d5 for i in block) == len(letters)
    assert sum(i.mnemonic == "jne" and operand(i.address, "jne") == 0x1700923 for i in block) == len(letters)
    assert sum(i.mnemonic == "mov" and "[rdi + 0x28]" in i.op_str for i in block) == len(letters) + 1
    words[b] = bytes(letters), kind
    print(hex(routes[b]), bytes([b] + letters), kind)

eof = operand(0x17008d5, "mov")
invalid = operand(0x1700988, "mov")
mask = operand(0x1707048, "movabs")
space = bytes(i for i in range(33) if mask >> i & 1)
assert space == b"\t\n\r "
cases = set()
for prefix in (b"", space, b" \n "):
    cases.add(prefix)
    cases.update(prefix + bytes([x]) for x in range(256) if x != 123)
    for b, (suffix, _) in words.items():
        for j in range(len(suffix)):
            stem = prefix + bytes([b]) + suffix[:j]
            cases.add(stem)
            cases.update(stem + bytes([x]) for x in range(256))
        cases.add(prefix + bytes([b]) + suffix + b"!")
    for tail in (b'[broken', b'"a"!', b'"\\u0061"', b'00', b'-0', b'-x', b'2.5e3!'):
        cases.add(prefix + tail)


def expected(buf, mismatch):
    data = buf.lstrip(space)
    n = len(buf) - len(data)
    def error(code, pos):
        return f"Value(Syntax {{ code: {code}, cursor: {n + pos} }})"
    def unexpected(kind, length):
        return f"BeforeTypeError {{ kind: {kind}, cursor: {n + length} }}"
    if not data:
        return error(operand(0x1707077, "mov"), 0)
    b = data[0]
    if b in words:
        suffix, kind = words[b]
        for j, c in enumerate(suffix, 1):
            if j >= len(data):
                return error(eof, j)
            if data[j] != c:
                return error(mismatch, j + 1)
        return unexpected(kind, len(suffix) + 1)
    if b == 91:
        return unexpected("Sequence", 0)
    if b == 34:
        return error(4, 1) if len(data) == 1 else unexpected("String", data.index(b'"', 1) + 1)
    if data == b'-':
        return error(operand(0x170016c, "mov"), 1)
    if data in (b'00', b'-x'):
        return error(operand(0x1700084 if b == 48 else 0x17001af, "mov"), 1 if b == 48 else 2)
    if 48 <= b <= 57 or b == 45:
        return unexpected("Number", len(data.rstrip(b'!')))
    return error(invalid, 0)


cases = sorted(cases)
stdin = ''.join(buf.hex() + '\n' for buf in cases)
run = subprocess.run
run(["rustc", "+1.95.0", "-V"], check=True)
out = Path("work/rpc05")
run(["cargo", "+1.95.0", "build", "-q", "--locked", "--offline", "-j2", "--manifest-path",
     crate / "Cargo.toml", "--target-dir", out], check=True)
run(["rustc", "+1.95.0", "--edition", "2024", packet / "probe.rs", "-L",
     f"dependency={out}/debug/deps", "--extern",
     f"node115_raw_response_translation={out}/debug/libnode115_raw_response_translation.rlib",
     "-o", "work/probe05"], check=True)


def compare(exe, code):
    lines = run([exe], input=stdin, text=True, capture_output=True, check=True).stdout.splitlines()
    assert len(lines) == len(cases)
    bad = [(b, got) for b, got in zip(cases, lines)
           if got != f"DecodeError(Collect({expected(b, code)}))"]
    print(exe, "code", code, "cases", len(lines), "mismatches", len(bad), bad[:1])
    return len(bad)


site = ins[0x1700923]
code = operand(site.address, "mov")
if "--baseline" in sys.argv:
    assert compare("work/base05", code) > 0
assert compare("work/probe05", code) == 0
# Corrupt the real immediate after authentication, decode again and compare.
raw = bytearray(site.bytes)
raw[site.imm_offset] ^= 1
changed = next(md.disasm(bytes(raw), site.address))
assert compare("work/probe05", changed.operands[-1].imm) == 3 * 10 * 255
