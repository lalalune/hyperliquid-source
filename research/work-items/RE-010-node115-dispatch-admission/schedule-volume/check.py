"""Run from repo root. Verify the two return paths and generate Rust test inputs."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone

sys.path.insert(0, "tools")
from risk_position_update115 import load_image

sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image(expected=sha)
print(sha, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(va, size):
    i = image.offset(va)
    return image.blob[i:i+size]


def body(start, end):
    assert image.exact_fde(start) == (start, end)
    raw = read(start, end-start)
    print(hex(start), len(raw), hashlib.sha256(raw).hexdigest())
    return {i.address: i for i in md.disasm(raw, start)}


def check(rows, at, stop, expected):
    while at < stop:
        i = rows[at]
        print(hex(at), i.bytes.hex(), i.mnemonic, i.op_str)
        if at in expected:
            assert i.mnemonic + " " + i.op_str == expected.pop(at)
        at += i.size
    assert at == stop and not expected


handler = body(0x2c06530, 0x2c068a1)
core = body(0x2c2cb40, 0x2c2cf4a)
check(handler, 0x2c067e8, 0x2c0685b, {
    0x2c067f9: "call 0x2c2cb40",
    0x2c067fe: "cmp word ptr [rsp + 0x40], 0x1a2",
    0x2c06805: "jne 0x2c0680b",
    0x2c06807: "mov al, 0xe",
    0x2c06809: "jmp 0x2c06859",
    0x2c0682f: "movaps xmm0, xmmword ptr [rsp + 0x40]",
    0x2c06853: "movaps xmmword ptr [rbx + 0x10], xmm0",
    0x2c06857: "mov al, 0xf",
    0x2c06859: "mov byte ptr [rbx], al",
})
check(core, 0x2c2cb79, 0x2c2cba5, {
    0x2c2cb79: "call 0x2a8ae60",
    0x2c2cb7e: "cmp rax, 0x5f5e100",
    0x2c2cb84: "jae 0x2c2cba5",
    0x2c2cb89: "cvtsi2sd xmm0, rax",
    0x2c2cb96: "mov word ptr [rbx], 0x11d",
    0x2c2cb9b: "movsd qword ptr [rbx + 8], xmm0",
})
div = core[0x2c2cb8e]
assert div.mnemonic == "divsd" and div.address + div.size + div.disp == 0x459498
literal = read(0x459498, 8)
print("0x459498", literal.hex())
divisor, = struct.unpack("<d", literal)
assert divisor == 100
limit = core[0x2c2cb7e].operands[1].imm
values = sorted({0, 1, 99, 100, 101, *range(limit-100, limit), *(2**i for i in range(27))})
lines = []
for v in values:
    bits, = struct.unpack("<Q", struct.pack("<d", v / divisor))
    lines.append(f"{v} {bits}\n")
Path(__file__).with_name("bits.txt").write_text("".join(lines), encoding="utf-8")
print(len(lines), "below threshold")

for rows, at in [(core, 0x2c2cb7e), (core, 0x2c2cb96), (core, 0x2c2cb9b),
                 (handler, 0x2c06853), (handler, 0x2c06857)]:
    i = rows[at]
    changed = bytearray(i.bytes)
    changed[-1] ^= 1
    replacement = next(md.disasm(bytes(changed), at))
    expected = {at: i.mnemonic + " " + i.op_str}
    try:
        check({at: replacement}, at, at+i.size, expected)
    except AssertionError:
        print("rejected", hex(at))
    else:
        raise ValueError("mutation survived")
