"""Static #115 Received caller check. Run from the repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(section, va, size):
    s = elf.get_section_by_name(section)
    pos = va - s["sh_addr"]
    assert 0 <= pos <= s["sh_size"] - size
    start = s["sh_offset"] + pos
    return raw[start:start + size]


def body(fde, start, end):
    # DWARF32 .eh_frame with zR CIE, PC-relative signed 4-byte pointers.
    length, back, delta, size = unpack_from("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    assert length >= 12 and cie == 0xca6ed8
    assert read(".eh_frame", cie + 4, 13) == bytes.fromhex("00000000 01 7a5200 017810 01 1b")
    assert (fde + 8 + delta, size) == (start, end - start)
    code = read(".text", start, size)
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} bytes", sha256(code).hexdigest())
    return code


def decode(code, start):
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    return ins


def gate(ins):
    seq = [(i.mnemonic, i.op_str) for a, i in ins.items() if 0x421021f <= a <= 0x4210244]
    assert seq == [
        ("movdqa", "xmm0, xmmword ptr [rsp]"),
        ("por", "xmm0, xmmword ptr [rsp + 0x10]"),
        ("pxor", "xmm1, xmm1"),
        ("pcmpeqd", "xmm1, xmm0"),
        ("movmskps", "eax, xmm1"),
        ("xor", "eax, 0xf"),
        ("mov", "rcx, r13"),
        ("je", "0x421033c"),
        ("cmp", "byte ptr [rcx], 0"),
        ("je", "0x421033c"),
    ], "amount gate"


decoder = decode(body(0xe32b24, 0x3897560, 0x389775e), 0x3897560)
start = 0x42100c0
code = body(0xe8a100, start, 0x42106a0)
caller = decode(code, start)
gate(caller)
for va, target in [(0x4210124, 0x3897560), (0x42104be, 0x3897340)]:
    i = caller[va]
    assert i.mnemonic == "call" and i.operands[0].imm == target
for va, dest, count in [(0x42100ec, 0x450f20, 16), (0x42100e4, 0x451390, 4)]:
    i = caller[va]
    assert i.mnemonic == "pcmpeqb" and i.address + i.size + i.disp == dest
    assert read(".rodata", dest, 16) == b'\x22' * count + bytes(16 - count)
    print(hex(dest), read(".rodata", dest, 16).hex())
for table, ranges in [
    (decoder, [(0x38975d8, 0x38975f7), (0x3897661, 0x38976ca)]),
    (caller, [(start, 0x421025e), (0x421033c, 0x4210347), (0x42104be, 0x42104c7)]),
]:
    for a, i in table.items():
        if any(lo <= a <= hi for lo, hi in ranges):
            print(f"{a:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")

# Flip JZ to JNZ in a private copy. Re-decode and check semantics past the digest guard.
bad = bytearray(code)
offset = 0x421023b - start
assert bad[offset:offset+2] == b'\x0f\x84'
bad[offset+1] ^= 1
changed = decode(bytes(bad), start)
assert changed[0x421023b].mnemonic == "jne"
try:
    gate(changed)
except AssertionError as err:
    assert str(err) == "amount gate"
    print("PASS rejected inverted 0x421023b branch with intact CFG destinations", flush=True)
else:
    raise AssertionError("mutant accepted")
subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                "--manifest-path", "src/evm/Cargo.toml", "--test", "received_gate"], check=True)
