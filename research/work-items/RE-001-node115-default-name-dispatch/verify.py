"""Review of the #115 default-name matcher. Reads the ELF, never runs it."""
from pathlib import Path
import hashlib
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from bole_rate115 import SHA256, load_image
from byte_progress import require
from default_name_115 import matcher_wrapper_decision

EXPECTED_BEFORE_TXT_EXACT = ['all 108 tests passed', 'submission kind 2 same custom False', 'submission kind 4 same custom True']

def before_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_TXT_EXACT else 'before.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if before_txt_exact_mismatch(open(_exact_dir / 'before.txt').read().splitlines()):
    raise AssertionError('before.txt exact mismatch')


image = load_image()
print("Linux x86-64 #115", SHA256)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
ins = {}
for va in [0x60bf5f0, 0x5e4bcf0, 0x6086b70, 0x60a7420, 0x607e710, 0x5d66e30]:
    a, b = image.exact_fde(va)
    code = bytes(image.blob[image.offset(a):image.offset(b-1)+1])
    print(f"{a:#x}..{b:#x}", hashlib.sha256(code).hexdigest())
    decoded = list(decoder.disasm(code, a))
    require(sum(i.size for i in decoded) == len(code), "decode gap")
    ins.update((i.address, i) for i in decoded)

# Both callers reach the same wrapper with r8 = matched node + 0x28.
for offset in [0, 0x60a7420 - 0x6086b70]:
    for addr, expected in [
        (0x6086bd7, "test rdi, rdi"), (0x6086bdf, "call 0x5d66e30"),
        (0x6086be4, "test rax, rax"), (0x6086be9, "lea r8, [rax + 0x28]"),
        (0x6086bf9, "call 0x60bf5f0"), (0x6086c47, "test rdi, rdi"),
        (0x6086c4c, "test rbp, rbp"), (0x6086c57, "test ah, 8"),
        (0x6086c5c, "test ah, 4"), (0x6086ca8, "test ah, 2"),
        (0x6086c69, "test rax, rax"), (0x6086c76, "test rax, rax"),
    ]:
        i = ins[addr + offset]
        require(f"{i.mnemonic} {i.op_str}" == expected, f"twin at {i.address:#x}")
        print(f"{i.address:#x} {i.bytes.hex()} {expected}")

def check(decoded, show=False):
    for va, expected in [
        (0x607e73d, "test rsi, rsi"), (0x607e740, "je 0x607e8e0"),
        (0x5d66e48, "cmp qword ptr [rdi + 0x18], 0x14"), (0x5d66e53, "test rbx, rbx"),
        (0x5d66e5f, "je 0x5d66eb0"), (0x5d66e61, "cmp qword ptr [rbx + 0x10], rbp"),
        (0x60bf5f8, "xor r14d, r14d"), (0x60bf615, "mov eax, dword ptr [rdi + 0xac]"),
        (0x60bf62e, "sub eax, 1"), (0x60bf636, "cmp eax, 2"), (0x60bf639, "jbe 0x60bf668"),
        (0x60bf653, "mov eax, r14d"), (0x60bf685, "call 0x60bb9a0"),
        (0x60bf68f, "movzx r15d, byte ptr [rsp]"), (0x60bf6a6, "test r15b, r15b"),
        (0x60bf6a9, "jne 0x60bf6f0"), (0x60bf6ab, "mov eax, dword ptr [rbx + 0xac]"),
        (0x60bf6b4, "je 0x60bf730"), (0x60bf6b6, "cmp eax, 2"),
        (0x60bf6b9, "je 0x60bf710"), (0x60bf71a, "call 0x5e4bcf0"),
        (0x60bf722, "test al, al"), (0x60bf724, "je 0x60bf6bb"),
        (0x60bf6bb, "mov rbx, qword ptr [rbp + 8]"),
        (0x60bf6c7, "cmp rbx, rdx"), (0x60bf6ca, "jne 0x60bf6f0"),
        (0x60bf6d2, "test rdx, rdx"), (0x60bf6d5, "je 0x60bf6f0"),
        (0x60bf6e1, "call 0x63f0aa0"), (0x60bf6e8, "sete r14b"),
        (0x60bf73f, "jne 0x60bf6bf"), (0x60bf75d, "call 0x63f0aa0"),
        (0x60bf777, "jmp 0x60bf6db"), (0x5e4bcfe, "je 0x5e4bd08"),
        (0x5e4bd10, "je 0x5e4bd00"), (0x5e4bd1c, "call 0x63f0aa0"),
    ]:
        i = decoded[va]
        require(f"{i.mnemonic} {i.op_str}" == expected, f"{va:#x} {i.mnemonic} {i.op_str}")
        if show:
            print(f"{va:#x} {i.bytes.hex()} {expected}")

check(ins, True)
for va in (0x60bf639, 0x60bf6a9, 0x60bf724, 0x60bf6ca, 0x5e4bd10):
    data = bytearray(ins[va].bytes)
    data[0] ^= 1
    changed, = decoder.disasm(data, va)
    try:
        check(ins | {va: changed})
    except ValueError as err:
        print("rejected", err)
    else:
        raise ValueError(f"branch inversion survived at {va:#x}")

for k in (0, 1, 2, 3, 4):
    name = (b"custom", 6)
    print(k, "custom vs custom", matcher_wrapper_decision(0, k, name, name))
print("PASS 6 FDEs, 2 direct callers, 5/5 branch inversions rejected")
