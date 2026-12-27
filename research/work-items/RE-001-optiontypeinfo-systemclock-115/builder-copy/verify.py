"""Static checks of the #115 SystemClock installer, option builder and record copy."""
from pathlib import Path
import hashlib
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import require

EXPECTED_BEFORE_VERIFIER_TXT_EXACT = ['7f6aead7b6e6c81935e4661874e0cfb78dcf1e76950173873192a509aa968d54  work/clock-builder-copy/cxx.txt', '7f6aead7b6e6c81935e4661874e0cfb78dcf1e76950173873192a509aa968d54  work/clock-builder-copy/rust-0.txt', '7f6aead7b6e6c81935e4661874e0cfb78dcf1e76950173873192a509aa968d54  work/clock-builder-copy/rust-3.txt', '7f6aead7b6e6c81935e4661874e0cfb78dcf1e76950173873192a509aa968d54  work/clock-builder-copy/model.txt', '231 tests passed, 0 failed', 'gate spots checked: 0x5fcdfad, 0x5fd4895, 0x5fd4c99', 'FAIL: model build_record mismatch']

def before_verifier_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_VERIFIER_TXT_EXACT else 'before-verifier.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if before_verifier_txt_exact_mismatch(open(_exact_dir / 'before-verifier.txt').read().splitlines()):
    raise AssertionError('before-verifier.txt exact mismatch')


image = load_image()
print("node #115", SHA256)
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
ins = {}
for va in (image.fde(0x5fd1a14)[0], 0x5fd0180, 0x5e332c0, 0x5fcc660, 0x5fd4c30):
    start, end = image.exact_fde(va)
    data = bytes(image.blob[image.offset(start):image.offset(end-1)+1])
    print(f"{start:#x}..{end:#x}", hashlib.sha256(data).hexdigest())
    seq = list(decoder.disasm(data, va))
    require(sum(i.size for i in seq) == len(data), "FDE decode")
    ins.update((i.address, i) for i in seq)

hooks = {0x64ed8d0: 0x5fcc660, 0x64ed958: 0x5fd4c30}
found = [(a, t, v, sym) for a, t, v, sym in image.relocations() if a in hooks]
require(sorted(found) == [(a, 8, v, 0) for a, v in hooks.items()], "relative pair")
for addr, _, value, _ in found:
    print(f"R_X86_64_RELATIVE {addr:#x} -> {value:#x}")

def check(code, dump=False):
    def at(va, expected):
        i = code[va]
        actual = f"{i.mnemonic} {i.op_str}"
        require(actual == expected, f"{va:#x} {actual}")
        if dump:
            print(f"{va:#x} {i.bytes.hex()} {actual}")

    for va, expected in [
        (0x5fd1a02, "xor esi, esi"), (0x5fd1a04, "mov ecx, 0x2000"),
        (0x5fd1a0c, "mov edx, 1"), (0x5fd1a14, "call 0x5fd0180"),
        (0x5fd0185, "pxor xmm1, xmm1"), (0x5fd0189, "or ch, 4"),
        (0x5fd01b2, "lea rbp, [rsp + 0x20]"), (0x5fd01c7, "mov rsi, rbp"),
        (0x5fd023a, "mov dword ptr [rsp + 0xc8], 0x16"),
        (0x5fd0245, "mov dword ptr [rsp + 0xcc], edx"),
        (0x5fd024c, "mov dword ptr [rsp + 0xd0], ecx"),
        (0x5fd025c, "movups xmmword ptr [rsp + 0x28], xmm1"),
        (0x5fd0261, "movups xmmword ptr [rsp + 0x38], xmm0"),
        (0x5fd0266, "call 0x5e332c0"), (0x5fcc664, "test edx, edx"),
        (0x5fcc668, "cmp edx, 1"), (0x5fcc66d, "xor eax, eax"),
        (0x5e33419, "mov rax, qword ptr [rbp + 0xa8]"),
        (0x5e33420, "mov qword ptr [rbx + 0xa8], rax"),
        (0x5e33427, "mov eax, dword ptr [rbp + 0xb0]"),
        (0x5e3342d, "mov dword ptr [rbx + 0xb0], eax"),
    ]:
        at(va, expected)

    for va, mnemonic, slot in [(0x5fd0197, "movq", 0x64ed8d0), (0x5fd01bb, "movhps", 0x64ed958)]:
        i = code[va]
        mem = i.operands[1].mem
        require(i.mnemonic == mnemonic and i.op_str.startswith("xmm0, ") and
                mem.base == X86_REG_RIP and va + i.size + mem.disp == slot, "hook load")
        if dump:
            print(f"{va:#x} {i.bytes.hex()} {mnemonic} xmm0, [{slot:#x}]")

    for j, (load, test, call, end) in enumerate([
        (0x5e332de, 0x5e332ee, 0x5e33303, 0x5e3330e),
        (0x5e3330e, 0x5e3332a, 0x5e3333f, 0x5e3334a),
        (0x5e3334a, 0x5e33366, 0x5e3337b, 0x5e33386),
        (0x5e33386, 0x5e333a5, 0x5e333ba, 0x5e333c5),
        (0x5e333c5, 0x5e333ed, 0x5e33408, 0x5e33419),
    ]):
        off = 0x18 + j * 32
        reg = "rbp" if j else "rsi"
        at(load, f"mov rax, qword ptr [{reg} + {off:#x}]")
        at(test, "test rax, rax")
        at(test + 3, f"je {end:#x}")
        at(call - 8, "mov edx, 2")
        at(call, "call rax")
        at(call + 2, f"movdqu xmm{j+1}, xmmword ptr [rbp + {off:#x}]")
        at(call + 2 + code[call + 2].size, f"movups xmmword ptr [rbx + {off:#x}], xmm{j+1}")

check(ins, True)
for va, index in [(0x5fd1a04, 2), (0x5fd0189, 2), (0x5fd0197, 4),
                  (0x5fd0266, 1), (0x5e332de, 3), (0x5e333ed + 3, 0), (0x5e3342d, 2)]:
    changed = bytearray(ins[va].bytes)
    changed[index] ^= 1
    alt, = decoder.disasm(changed, va)
    try:
        check(ins | {va: alt})
    except ValueError as e:
        print(f"rejected {va:#x}+{index} {e}")
    else:
        raise ValueError(f"mutation accepted at {va:#x}")
print("PASS 5 FDEs, 2 relative relocations, 5 manager branches, 7/7 mutations rejected")
