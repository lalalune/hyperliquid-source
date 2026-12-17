"""Static #115 local fold check. Run from repository root with Python 3."""
import hashlib
import os
from pathlib import Path
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3914420
CALLEE = 0x3beb390
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(data, start):
    ins = {i.address: i for i in md.disasm(data, start)}
    require(sum(i.size for i in ins.values()) == len(data), "short decode")
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def load():
    with TARGET.open("rb") as f:
        require(hashlib.sha256(f.read()).hexdigest() == SHA, "wrong ELF")
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        dwarf = elf.get_dwarf_info()
        eh = dwarf.eh_frame_sec
        frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
        for start, size, va in [(CALLEE, 880, 0x1242204), (0x442db80, 144, 0x12a07b0),
                                (0x4473d10, 13269, 0x12a5080), (START, 595, 0x12254ec)]:
            h = frames._parse_entry_at(va - eh.address).header
            require((h.initial_location, h.address_range) == (start, size), "FDE mismatch")
            print(f"FDE {va:#x} [{start:#x},{start+size:#x}) {size}")
            f.seek(text["sh_offset"] + start - text["sh_addr"])
            data = f.read(size)
            ins = decode(data, start)
            if start != CALLEE:
                calls = [i for i in ins.values() if i.mnemonic == "call" and i.op_str == hex(CALLEE)]
                require(len(calls) == 1, "missing or repeated direct call")
                show(calls[0])
            if start == START:
                return data


def fold(data, lengths, report=False):
    ins = decode(data, START)
    # Validate data flow around the call and both exits from the length test.
    facts = {
        0x3914453: "test rdx, rdx", 0x3914456: "je 0x39145f8",
        0x391445f: "imul rbp, rdx, 0x98", 0x3914494: "add r14, 0x98",
        0x39144b6: "je 0x39145f8", 0x39144e1: "mov ecx, dword ptr [r14 + 0x90]",
        0x39144ec: "movups xmm0, xmmword ptr [r14 + 0x80]",
        0x39144e8: "mov dword ptr [rsp + 0x60], ecx",
        0x39144f4: "movaps xmmword ptr [rsp + 0x50], xmm0",
        0x3914509: "movzx r8d, byte ptr [rcx + 1]", 0x391450e: "movzx ecx, byte ptr [rcx]",
        0x391446a: "lea r13, [rsp + 0x10]", 0x3914515: "mov rdi, r13",
        0x3914518: "mov rsi, r14", 0x391451b: "lea rdx, [rsp + 0x50]",
        0x3914520: "call 0x3beb390", 0x3914525: "mov r12, qword ptr [rsp + 0x20]",
        0x391452a: "test r12, r12", 0x3914533: "mov r15, qword ptr [rsp + 0x10]",
        0x391453e: "jo 0x3914480", 0x3914544: "mov rax, qword ptr [rsp + 0x18]",
        0x3914574: "lea rax, [r14 + 0x80]", 0x3914580: "lea rdx, [r13*2]",
        0x3914588: "add rdx, r13", 0x391458b: "shl rdx, 4",
        0x3914592: "mov dword ptr [rcx + rdx + 0x10], esi",
        0x3914599: "movups xmmword ptr [rcx + rdx], xmm0",
        0x391459d: "mov qword ptr [rcx + rdx + 0x18], r15",
        0x39145a7: "mov qword ptr [rcx + rdx + 0x20], rax",
        0x39145ac: "mov qword ptr [rcx + rdx + 0x28], r12",
        0x39145b1: "inc r13", 0x39145c8: "jmp 0x3914494",
        0x39145d8: "je 0x3914480", 0x39145f3: "jmp 0x3914480",
    }
    for pc, expected in facts.items():
        i = ins[pc]
        if report:
            show(i)
        require(i.mnemonic + " " + i.op_str == expected, hex(pc))
    branch = ins[0x391452d]
    if report:
        show(branch)
    require(branch.mnemonic in ("je", "jne"), "length predicate")
    retained = []
    for key, length in enumerate(lengths, 1):
        taken = (length == 0) == (branch.mnemonic == "je")
        pc = branch.operands[0].imm if taken else branch.address + branch.size
        # Valid Vec capacities, zero capacity for empty results, successful growth.
        while pc != 0x3914494:
            i = ins[pc]
            if pc == 0x39145b1:
                retained.append((key, length))
            if i.mnemonic == "jmp" or pc == 0x39145d8:
                pc = i.operands[0].imm
            else:
                require(not i.group(capstone.CS_GRP_JUMP) or pc in (0x391453e, 0x3914567),
                        "unmodeled edge")
                pc += i.size
    return retained


print("RE-007 #3916 part-risk-54", SHA, "capstone", capstone.__version__, "elftools", elftools.__version__)
data = load()
# Synthetic callee lengths for the Rust test in input order. Final key repeats key 1.
lengths = [1, 0, 2, 0, 1]
keys = [1, 2, 3, 4, 1]
expected = [(keys[i-1], n) for i, n in fold(data, lengths, True)]
cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2", "--manifest-path",
       "src/node115-risk-deficit-consume/Cargo.toml", "--test", "grouped_fold", "--", "--nocapture", "--test-threads=1"]
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
print(*cmd)
run = subprocess.run(cmd, env=dict(os.environ, CARGO_TARGET_DIR=str(Path("work/54build").resolve())),
                     capture_output=True, text=True)
if run.returncode:
    raise SystemExit(run.stdout + run.stderr)
actual = []
for line in run.stdout.splitlines():
    if "retained " in line or "test result:" in line:
        print(line)
    if "retained " in line:
        actual.append(tuple(map(int, line.split("retained ")[1].split())))
require(actual == expected, "Rust vs static branch mismatch")
print("static fold vs Rust", expected)
bad = bytearray(data)
bad[0x391452e - START] ^= 1  # near JE -> JNE, same displacement
mutant = [(keys[i-1], n) for i, n in fold(bad, lengths)]
require(mutant == [(2, 0), (4, 0)] and mutant != actual, "mutation survived")
print("rejected inverted length branch", mutant)
