"""Offline RE-005 #3907 response discriminant diagnostics. Run from repo root."""
import hashlib
import re
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print("RE-005 #3907 node #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


def body(fde, start, end):
    _, back, relative, length = struct.unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert read(cie + 4, 13) == bytes.fromhex("00000000 01 7a5200 017810 01 1b")
    assert (fde + 8 + relative, length) == (start, end - start)
    code = {i.address: i for i in decoder.disasm(read(start, length), start)}
    assert sum(i.size for i in code.values()) == length
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {len(code)} instructions")
    return code


ins = body(0xfc60bc, 0x5aac7c0, 0x5aacc22)
ins.update(body(0xf9c404, 0x5821150, 0x5821243))


def check(addr, expected):
    i = ins[addr]
    actual = f"{i.mnemonic} {i.op_str}"
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {actual}")


def ref(addr, op, reg):
    i = ins[addr]
    assert i.mnemonic == op and i.reg_name(i.operands[0].reg) == reg
    mem = i.operands[1].mem
    assert mem.base == X86_REG_RIP and not mem.index
    if op == "shufpd":
        assert i.operands[2].imm == 2
    va = addr + i.size + mem.disp
    print(f"{addr:x} {op} {i.op_str} -> {va:#x}")
    return va


for call, load in [(0x5aac7d5, 0x5aac7e6), (0x5aac941, 0x5aac954), (0x5aac9f2, 0x5aaca05)]:
    check(call, "call 0x5821150")
    check(load, "mov eax, dword ptr [rsp + 4]")
check(0x58211dc, "mov dword ptr [rdi + 4], edx")
check(0x58211df, "mov byte ptr [rdi], 0x12")
# Marker 252 resolves through the reader's signed relative jump table.
table = ref(0x58211a9, "lea", "r8")
assert table + struct.unpack("<i", read(table + 4, 4))[0] == 0x58211c5
check(0x58211c5, "mov edx, dword ptr [rcx + 1]")
check(0x58211c8, "mov r8d, 5")
for address, expected in {
    0x5aac7de: "cmp al, 0x12", 0x5aac94a: "cmp bpl, 0x12", 0x5aac9fb: "cmp sil, 0x12",
    0x5aac7ea: "test eax, eax", 0x5aac964: "test eax, eax", 0x5aac86f: "test edi, edi",
    0x5aac871: "je 0x5aaca51", 0x5aac7f2: "cmp eax, 1",
    0x5aac9c8: "mov qword ptr [rbx + 0x10], rax",
    0x5aaca9c: "mov qword ptr [rbx + 0x10], rdx",
    0x5aacaa0: "mov qword ptr [rbx + 0x18], rcx",
    0x5aaca37: "movq xmm0, rcx", 0x5aacb39: "movq xmm0, rcx",
    0x5aac7ec: "je 0x5aac93b", 0x5aac7f5: "je 0x5aac8fb",
    0x5aac7fe: "jne 0x5aac9ba", 0x5aac95e: "je 0x5aac9ec",
    0x5aac966: "jne 0x5aaca30", 0x5aaca0d: "ja 0x5aacb32",
    0x5aac85e: "movzx edi, byte ptr [rsi]", 0x5aac87a: "jne 0x5aaca7f",
    0x5aac9ba: "mov byte ptr [rbx + 8], 5", 0x5aac9be: "mov dword ptr [rbx + 0xc], eax",
    0x5aac9db: "jmp 0x5aacaa4", 0x5aaca7f: "mov sil, 5",
    0x5aaca99: "mov dword ptr [rbx + 0xc], edi", 0x5aacaa4: "mov qword ptr [rbx + 0x20], rax",
    0x5aac958: "mov bpl, 5", 0x5aaca4c: "jmp 0x5aacbed", 0x5aacb4e: "jmp 0x5aacbed",
    0x5aacbed: "shl rax, 0x20", 0x5aacbfe: "mov qword ptr [rbx + 8], rax",
    0x5aacc02: "movupd xmmword ptr [rbx + 0x10], xmm0",
    0x5aacc07: "mov qword ptr [rbx + 0x20], rdx", 0x5aacc0b: "mov qword ptr [rbx], 5",
}.items():
    check(address, expected)


def high_lane(addr):
    return int.from_bytes(read(ref(addr, "shufpd", "xmm0") + 8, 8), "little")


paths = [
    ("outer", 0x5aac7fb, ref(0x5aac9c1, "lea", "rax"), ins[0x5aac9cc].operands[1].imm,
     ref(0x5aac9d4, "lea", "rax")),
    ("option", 0x5aac877, ref(0x5aaca82, "lea", "rdx"), ins[0x5aac845].operands[1].imm,
     ref(0x5aac84a, "lea", "rax")),
    ("result", 0x5aac95b, ref(0x5aaca30, "lea", "rcx"), high_lane(0x5aaca3c),
     ref(0x5aaca45, "lea", "rdx")),
    ("client", 0x5aaca09, ref(0x5aacb32, "lea", "rcx"), high_lane(0x5aacb3e),
     ref(0x5aacb47, "lea", "rdx")),
]


def bounds(blob, cmp_addr):
    if len(blob) < 16:
        raise ValueError("bounds blob truncated: %d bytes" % len(blob))
    kind, lo, hi = struct.unpack("<QII", blob)
    cmp = ins[cmp_addr]
    assert cmp.mnemonic == "cmp" and (kind, lo, hi) == (0, 0, cmp.operands[1].imm), "range vs cmp"
    return lo, hi


expected = []
for path, branch, string, size, descriptor in paths:
    data = read(descriptor, 16)
    lo, hi = bounds(data, branch)
    print(path, data.hex(), size, "bytes")
    for found in [hi + 1, 255 if path == "option" else 0xffffffff]:
        expected.append(f"variant {path} {found} {lo} {hi} {read(string, size).decode()}")
    bad = bytearray(data)
    bad[12] ^= 1
    try:
        bounds(bad, branch)
    except AssertionError as err:
        assert str(err) == "range vs cmp"
    else:
        raise AssertionError("corrupted upper bound passed")
print("4 descriptor mutations rejected independently of digest")
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
cmd = "cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-gossip-response-composed/Cargo.toml -- --nocapture --test-threads=1"
print(cmd)
out = subprocess.check_output(cmd.split(), text=True)
rows = re.findall(r"variant (?:outer|option|result|client) [0-9]+ .*", out)
for line in out.splitlines():
    if line.startswith("test result:"):
        print(line)
print(*rows, sep="\n")
assert sorted(rows) == sorted(expected), expected
print("8/8 Rust diagnostics match ELF fields")
