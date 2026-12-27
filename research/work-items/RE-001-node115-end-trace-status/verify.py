"""RE-001 #3906. Check three #115 status paths."""
import hashlib
import json
from pathlib import Path
import runpy
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import require
import slot_replace_4cc80_115 as stats
import take_record_4e420_115 as trace

SOURCE = HERE.parent / "RE-002-node115-rocksdb-snappy-source-link/linked-comparison.json"
plt_name = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))["plt_import"]
SYMBOLS = {
    0x5d4e420: "DBImpl8EndTraceEv",
    0x5d4cc80: "DBImpl15GetStatsHistory",
    0x61cf670: "StatusC2ENS0_4Code",
    0x5d49b10: "StatusaSEOS0_",
    0x5d4fce0: "StatusC2ERKS0_",
    0x61cf610: "Status9CopyStateEPKc",
    0x609e510: "Customizable13GetOptionsMap",
    0x5d36110: "Hashtable",
}
# The option packet identifies the invoker and host by their call and typeinfo
# chain. They have no source-link row in the six-body Status comparison.
CLOCK = {
    0x5fd4c30: (0x5fd4cc1, "c916c63a804af8800e5bde1dc73483727171dad2ff2a19b951ab950dfcbe498d"),
    0x5fd46c0: (0x5fd4c2e, "7991a7246e8a163e32360e549bef90078f53da221869387497cb07304cc45f59"),
}
IMPORTS = {
    0x63f0e30: "_Znam", 0x63f0dc0: "_ZdaPv",
    0x63f0e00: "__memcpy_chk", 0x63f0a80: "strlen", 0x63f1950: "__strncpy_chk",
}


def decode(image):
    source = json.loads(SOURCE.read_bytes())
    require(source["target_sha256"] == SHA256, "source link target")
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    instructions = {}
    for va in (*SYMBOLS, *CLOCK):
        start, end = image.exact_fde(va)
        code = image.blob[image.offset(start):image.offset(end - 1) + 1]
        digest = hashlib.sha256(code).hexdigest()
        if va in CLOCK:
            require((end, digest) == CLOCK[va], "clock extent/digest")
            name = "SystemClock option packet"
        else:
            row, = (r for r in source["records"] if r["start"] == start)
            require((end, digest) == (row["end"], row["sha256"]), "source link extent/digest")
            name, = {b["symbol"] for b in row["builds"] if SYMBOLS[va] in b["symbol"]}
        print(f"{start:#x}..{end:#x} {digest} {name}")
        decoded = list(decoder.disasm(bytes(code), va))
        require(sum(i.size for i in decoded) == len(code), "incomplete decode")
        instructions.update((i.address, i) for i in decoded)
    for va, name in IMPORTS.items():
        require(plt_name(image, va) == name, f"PLT {name}")
        print(f"{va:#x} {name}")
    return instructions


def check(image, ins, show=False):
    def at(address, expected):
        i = ins[address]
        actual = i.mnemonic + " " + i.op_str
        require(actual == expected, f"{address:#x} {actual} expected {expected}")
        if show:
            print(f"{address:#x} {i.bytes.hex():<19} {actual}")

    def ptr(address):
        i = ins[address]
        src = i.operands[1].mem
        require(i.mnemonic == "lea" and i.op_str.startswith("rax, ") and
                src.base == X86_REG_RIP, "slice address")
        va = address + i.size + src.disp
        if show:
            print(f"{address:#x} {i.bytes.hex():<19} {i.mnemonic} {i.op_str} -> {va:#x}")
        return va

    at(0x5d4e44e, "call 0x606ca40")
    at(0x5d4e455, "mov dword ptr [rbx], 0")
    at(0x5d4e45f, "mov rsi, qword ptr [rbp + 0x650]")
    at(0x5d4e46e, "test rsi, rsi")
    at(0x5d4e471, "je 0x5d4e520")
    at(0x5d4e52f, "lea rbp, [rsp + 0x20]")
    at(0x5d4e54a, "mov rdi, rbp")
    at(0x5d4cca5, "test r8, r8")
    at(0x5d4cca8, "je 0x5d4ce08")
    for start, code, length, primary, offset, lea, esi, size, message in (
        (0x5d4e520, 5, 22, 0x43c424, 0x14, 0x5d4e543, 0x5d4e53e, 0x5d4e54d, b"No trace file to close"),
        (0x5d4ce08, 4, 32, 0x960ee0, 0x0f, 0x5d4ce21, 0x5d4ce28, 0x5d4ce2d, b"stats_iterator not preallocated."),
    ):
        detail = ptr(start)
        at(start + 7, "mov rcx, rsp")
        at(start + 10, "xor r9d, r9d")
        at(start + 13, "xor edx, edx")
        at(start + offset, "mov qword ptr [rsp + 0x10], rax")
        at(start + offset + 5, "lea r8, [rsp + 0x10]")
        require((ptr(lea), detail) == (primary, 0x4376fd), "slice pointers")
        at(esi, f"mov esi, {code}")
        at(size, "mov qword ptr [rsp + 0x18], 0")
        at(size + 9, "mov qword ptr [rsp], rax")
        at(size + 13, f"mov qword ptr [rsp + 8], {length:#x}")
        at(size + 22, "call 0x61cf670")
        pos = image.offset(primary)
        require(image.blob[pos:pos+length] == message, "literal")
        if show:
            print(f"{primary:#x} {message.hex()} {length} bytes, detail length 0")
        if code == 5:
            require((trace.REPORT_CODE, trace.REPORT_MESSAGE.encode(), trace.REPORT_DETAIL) ==
                    (code, message, ""), "EndTrace model")
        else:
            require(stats.REPORT_MESSAGE == message and stats.REPORT_BLOCK == (primary, length, detail, 0)
                    and stats.REPORT_REGS == {"esi": code, "edx": 0, "r9": 0}, "stats model")

    # GetOptionsMap receives &id in R8 and &options in R9. A successful
    # empty ID exposes the size qword, independent of the status detail.
    require(ptr(0x5fd4b88) == 0x4376fd and ptr(0x5fd4ba6) == 0x433f9f, "clock slices")
    pos = image.offset(0x433f9f)
    require(image.blob[pos:pos+20] == b"Cannot reset object ", "clock literal")
    if show:
        print("0x433f9f", image.blob[pos:pos+20].hex(), "20 bytes, detail length 0")
    for va, expected in [
        (0x5fd4c60, "call 0x5fd46c0"), (0x5fd4783, "lea rax, [rsp + 0x40]"),
        (0x5fd4788, "lea r15, [rsp + 0x50]"), (0x5fd478d, "mov qword ptr [rsp + 0x10], rax"),
        (0x5fd480a, "mov r9, r15"), (0x5fd4810, "lea r8, [rsp + 0x90]"),
        (0x5fd486f, "mov qword ptr [rsp + 0x68], 0"), (0x5fd489a, "call 0x609e510"),
        (0x5fd489f, "cmp byte ptr [rsp + 0x20], 0"), (0x5fd48a4, "je 0x5fd4928"),
        (0x5fd4928, "cmp qword ptr [rsp + 0x98], 0"), (0x5fd4931, "jne 0x5fd4a80"),
        (0x5fd4937, "cmp qword ptr [rsp + 0x68], 0"), (0x5fd493d, "jne 0x5fd4b88"),
        (0x5fd494b, "movups xmmword ptr [r13], xmm0"), (0x5fd4950, "test rdi, rdi"),
        (0x5fd4b8f, "xor r9d, r9d"), (0x5fd4b92, "xor edx, edx"),
        (0x5fd4b94, "mov rdi, rbx"), (0x5fd4b97, "mov r8, qword ptr [rsp + 0x10]"),
        (0x5fd4b9c, "mov qword ptr [rsp + 0x40], rax"), (0x5fd4ba1, "lea rcx, [rsp + 0x30]"),
        (0x5fd4bad, "mov esi, 3"), (0x5fd4bb2, "mov qword ptr [rsp + 0x30], rax"),
        (0x5fd4bb7, "mov qword ptr [rsp + 0x48], 0"), (0x5fd4bc0, "mov qword ptr [rsp + 0x38], 0x14"),
        (0x5fd4bc9, "call 0x61cf670"), (0x5fd4bce, "jmp 0x5fd48cb"),
        (0x5fd48da, "mov rdi, r15"), (0x5fd48dd, "call 0x5d36110"),
        (0x61cf688, "mov rbp, qword ptr [rcx + 8]"), (0x61cf68c, "mov r15, qword ptr [r8 + 8]"),
        (0x61cf690, "mov byte ptr [rdi + 1], dl"), (0x61cf695, "mov byte ptr [rdi], sil"),
        (0x61cf698, "lea r12, [r15 + rbp + 2]"), (0x61cf69d, "test r15, r15"),
        (0x61cf6a0, "mov byte ptr [rdi + 2], r9b"), (0x61cf6a4, "cmove r12, rbp"),
        (0x61cf6b8, "lea r14, [r12 + 1]"), (0x61cf6c5, "call 0x63f0e30"),
        (0x61cf6d1, "mov rdx, rbp"), (0x61cf6d7, "call 0x63f0e00"),
        (0x61cf6df, "test r15, r15"), (0x61cf6e2, "jne 0x61cf720"),
        (0x61cf6e8, "mov byte ptr [r8 + r12], 0"), (0x61cf6ed, "mov qword ptr [rbx + 8], r8"),
        (0x61cf720, "mov eax, 0x203a"), (0x61cf728, "mov rdx, r15"),
        (0x61cf72b, "mov word ptr [r8 + rbp], ax"), (0x61cf749, "mov rsi, qword ptr [rax]"),
        (0x61cf74f, "call 0x63f0e00"), (0x61cf759, "jmp 0x61cf6e4"),
        (0x5d4e56e, "call 0x5d49b10"), (0x5d49b13, "je 0x5d49b78"),
        (0x5d49b50, "mov rdx, qword ptr [rsi + 8]"), (0x5d49b58, "mov qword ptr [rsi + 8], 0"),
        (0x5d49b64, "mov qword ptr [rdi + 8], rdx"), (0x5d49b70, "jmp 0x63f0dc0"),
        (0x5d4fd00, "mov qword ptr [rdi + 8], 0"), (0x5d4fd08, "mov rsi, qword ptr [rsi + 8]"),
        (0x5d4fd10, "test rsi, rsi"), (0x5d4fd13, "je 0x5d4fd4c"),
        (0x5d4fd1b, "call 0x61cf610"), (0x61cf621, "call 0x63f0a80"),
        (0x61cf626, "lea rbx, [rax + 1]"), (0x61cf62d, "call 0x63f0e30"),
        (0x61cf635, "mov rdx, rbx"), (0x61cf63e, "call 0x63f1950"),
    ]:
        at(va, expected)


EXPECTED_BEFORE_TXT_EXACT = ["report 5 'No trace file to close' detail bytes 68", "CopyState 'a\\x00b'", 'options 0 status 0 None object None', "options 1 TypeError can't concat int to bytes", 'options 18446744073709551616 status 0 None object None']

def before_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BEFORE_TXT_EXACT else 'before.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if before_txt_exact_mismatch(open(_exact_dir / 'before.txt').read().splitlines()):
        raise AssertionError('before.txt exact mismatch')
    image = load_image()
    print("node #115", SHA256)
    ins = decode(image)
    check(image, ins, show=True)
    # Mutate only local instruction copies after checking the original digest.
    for va, index in [(0x5d4e520, 3), (0x5d4e53e, 1), (0x5d4e54d, 5),
                      (0x5d4ce3a, 5), (0x61cf6e2, 0), (0x61cf720, 1),
                      (0x5d49b58, 4), (0x61cf621, 1),
                      (0x5fd4937, 4), (0x5fd493d, 1), (0x5fd4bb7, 5)]:
        data = bytearray(ins[va].bytes)
        data[index] ^= 1
        decoder = Cs(CS_ARCH_X86, CS_MODE_64)
        decoder.detail = True
        changed, = decoder.disasm(bytes(data), va)
        try:
            check(image, ins | {va: changed})
        except ValueError as err:
            print(f"rejected {va:#x}+{index} {err}")
        else:
            raise ValueError(f"accepted mutation at {va:#x}")
    print("PASS 10 FDEs, 5 PLT imports, 3 callers, 11/11 mutations rejected")


if __name__ == "__main__":
    main()
