"""Static node #115 observations and differential test of independent Rust."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("Run without -O")
packet = Path(__file__).resolve().parent
root = packet.parents[2]
target = (root / "artifacts/node/115/hl-node").open("rb")
digest = hashlib.file_digest(target, "sha256").hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(target)
assert elf.little_endian and elf["e_machine"] == "EM_X86_64"
print("RE-005 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(va, size):
    target.seek(next(elf.address_offsets(va, size)))
    data = target.read(size)
    assert len(data) == size
    return data


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
assert read(0xca6ed8 + 8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
for fde, start, size in [(0xfc5d8c, 0x5aaa810, 851), (0xf3bedc, 0x4fb65f0, 317),
                         (0xf9c550, 0x5821f30, 422), (0xf9c7a4, 0x5822910, 640)]:
    # Shared zR CIE, signed PC-relative 32-bit initial location.
    length, back, delta, span = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 4 - back == 0xca6ed8
    assert (fde + 8 + delta, span) == (start, size)
    body = list(md.disasm(read(start, size), start))
    assert sum(i.size for i in body) == size
    ins.update((i.address, i) for i in body)
    print(f"FDE {fde:x} [{start:x},{start+size:x}) {len(body)} instructions")


def check(a, expected):
    i = ins[a]
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(a), actual, expected)
    print(f"{a:x} {i.bytes.hex()} {actual}")
    return i


def rip(a, reg):
    i = ins[a]
    assert i.mnemonic == "lea" and i.op_str.startswith(reg + ", [rip ")
    return a + i.size + i.disp


def literal(a):
    return int.from_bytes(read(rip(a, "rsi"), 4), "little")


check(0x5aaa829, "sub rcx, 3")
check(0x5aaa832, "cmovae rax, rcx")
check(0x5aaa839, "je 0x5aaa892")
check(0x5aaa89f, "call 0x5821f30")
check(0x5aaa8ae, "cmp dword ptr [r15 + 8], 1")
check(0x5aaa8b3, "jne 0x5aaa977")
check(0x5aaa9d9, "call 0x4fb65f0")
check(0x4fb66b8, "call 0x5b56e10")
check(0x5aaa8c6, "call 0x5821f30")
check(0x5aaa8d9, "mov rax, qword ptr [r15 + 0x10]")
check(0x5aaa8e4, "movsxd rax, dword ptr [rcx + rax*4]")
check(0x5aaa8e8, "add rax, rcx")
check(0x5aaa8eb, "jmp rax")
table = rip(0x5aaa8dd, "rcx")
prefix = bytes([literal(0x5aaa892), literal(0x5aaa8b9)])
assert prefix == b"\0\1" and table == 0x939ef0
check(0x5821f38, "mov ebx, dword ptr [rsi]")
check(0x5821f3a, "cmp ebx, 0xfb")
check(0x5821f40, "jae 0x5821f5c")
check(0x5821f54, "mov byte ptr [rcx + rsi], bl")
check(0x5aaaa66, "call 0x5821f30")
check(0x5aaaaa0, "call 0x5821f30")
check(0x5aaaab3, "mov rdx, qword ptr [r15 + 0x18]")
check(0x5aaaabd, "call 0x5822910")
check(0x5aaaacc, "mov rdx, qword ptr [r15 + 0x20]")
check(0x5aaaad6, "call 0x5822910")
check(0x5aaaae3, "je 0x5aaaa75")
check(0x5aaaa75, "mov qword ptr [rbx], 8")


def routes(data):
    result = []
    for index, offset in enumerate(struct.unpack("<7i", data)):
        entry = table + offset
        tag = literal(entry)
        if tag != index:
            raise ValueError(f"entry {index} writes {tag}")
        after = entry + ins[entry].size
        join = ins[after].operands[0].imm if ins[after].mnemonic == "jmp" else after
        assert join in (0x5aaaa60, 0x5aaaa9a)
        result.append((entry, tag, join == 0x5aaaa9a))
    return result


data = read(table, 28)
arms = routes(data)
assert [tag for _, tag, paired in arms if paired] == [1, 5, 6]
try:
    routes(data[:4] + data[:4] + data[8:])
except ValueError as exc:
    print("corrupt table rejected:", exc)
else:
    raise AssertionError("redirected arm accepted")

small = check(0x5822915, "cmp rdx, 0xfb").operands[1].imm
check(0x582291c, "jae 0x582293a")
check(0x582292f, "mov byte ptr [rcx + rax], dl")
medium = check(0x582293a, "cmp rdx, 0x10000").operands[1].imm
check(0x5822941, "jae 0x582297b")
check(0x582297b, "mov rax, rdx")
large = 1 << check(0x582297e, "shr rax, 0x20").operands[1].imm
check(0x5822982, "jne 0x58229bb")
formats = []
for marker, store in [(0x5822957, 0x5822970), (0x5822998, 0x58229b1), (0x58229cf, 0x58229e8)]:
    for a in (marker, store):
        assert ins[a].mnemonic == "mov" and "[r8 + rax]" in ins[a].op_str
        print(f"{a:x} {ins[a].bytes.hex()} mov {ins[a].op_str}")
    formats.append((ins[marker].operands[1].imm, ins[store].operands[0].size))


def scalar(value):
    if isinstance(value, bool) or not 0 <= value <= 0xffffffffffffffff:
        raise ValueError("scalar value out of u64 range: %r" % (value,))
    if value < small:
        return bytes([value])
    marker, width = formats[int(value >= medium) + int(value >= large)]
    return bytes([marker]) + value.to_bytes(width, "little")


values = [0, small-1, small, medium-1, medium, large-1, large, 2**64-1]
cases = {}
for entry, tag, paired in arms:
    head = prefix + bytes([tag])
    print(f"arm {entry:x} {head.hex()} pair={paired}")
    if paired:
        for x in values:
            for y in values:
                cases[f"{tag} {x} {y}"] = (head + scalar(x) + scalar(y)).hex()
    else:
        cases[str(tag)] = head.hex()
valid = len(cases)
for _, tag, paired in arms:
    cases[str(tag) if paired else f"{tag} 0 0"] = "InvalidClientBlocksError"
for tag in (7, 2**32-1):
    for suffix in ("", " 0 0"):
        cases[str(tag) + suffix] = "InvalidClientBlocksError"

with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    debug = Path(tmp) / "debug"
    subprocess.run(["cargo", "+1.95.0", "build", "-q", "--locked", "--offline", "-j2",
                    "--target-dir", tmp, "--manifest-path",
                    root / "src/node115-replay-wire-encoder/Cargo.toml"], check=True)
    probe = Path(tmp) / "probe"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                    "-L", f"dependency={debug}/deps", "--extern",
                    f"node115_replay_wire_encoder={debug}/libnode115_replay_wire_encoder.rlib",
                    "-o", probe], check=True)
    rows = subprocess.check_output([probe], text=True, input="\n".join(cases) + "\n").splitlines()
    for (case, expected), actual in zip(cases.items(), rows, strict=True):
        assert actual == expected, (case, expected, actual)
        if case in ("1 250 251", "5 65535 65536", "6 4294967295 4294967296", "7"):
            print(case, "=>", actual)
print("Rust wire matches", valid, "invalid inputs rejected", len(cases)-valid)
