"""RE-001 #3906. Read six #115 FDEs and check the two status paths."""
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
    for va, fragment in SYMBOLS.items():
        start, end = image.exact_fde(va)
        row, = (r for r in source["records"] if r["start"] == start)
        code = image.blob[image.offset(start):image.offset(end - 1) + 1]
        digest = hashlib.sha256(code).hexdigest()
        require((end, digest) == (row["end"], row["sha256"]), "source link extent/digest")
        name, = {b["symbol"] for b in row["builds"] if fragment in b["symbol"]}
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

    for va, expected in [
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


def main():
    image = load_image()
    print("node #115", SHA256)
    ins = decode(image)
    check(image, ins, show=True)
    # Mutate only local instruction copies after checking the original digest.
    for va, index in [(0x5d4e520, 3), (0x5d4e53e, 1), (0x5d4e54d, 5),
                      (0x5d4ce3a, 5), (0x61cf6e2, 0), (0x61cf720, 1),
                      (0x5d49b58, 4), (0x61cf621, 1)]:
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
    print("PASS 6 FDEs, 5 PLT imports, 2 callers, 8/8 mutations rejected")


if __name__ == "__main__":
    main()
