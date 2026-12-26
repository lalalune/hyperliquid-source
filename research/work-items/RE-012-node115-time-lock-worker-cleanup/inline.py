"""RE-012 #3927. Compare inline ownership checks and exception routes."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Image, SHA256, TARGET, require

PACKET = Path("research/work-items/RE-012-node115-time-lock-worker-cleanup")
WORKER, PAIR, OPTIONAL = 0x5a35f50, 0x5a51980, 0x5a515f0
FREE, GUARD, PANIC = 0x64df4a0, 0x64e0a28, 0x64df4c0


def load():
    data = Path(TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "node digest")
    return Image(data)


def model(image):
    # Reuse the original Rust objects with only the recorded relocation fields placed.
    raw = (PACKET / "bodies.bin").read_bytes()
    ledger = (PACKET / "census.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() ==
            "0b0ae1c5c7e44907bfe37174567a6f270cfc90b8b07475eb306f38fab48a7d7a", "objects")
    require(hashlib.sha256(ledger).hexdigest() ==
            "30b1c87c3cc9dac260caecdd7a4808c7b08da5e20112b67194fa839dd894c7ca", "bindings")
    for row in json.loads(ledger)["records"]:
        start, offset = row["start"], row["source_offset"]
        size = row["end"] - start
        placed = bytearray(raw[offset:offset+size])
        for field, _, destination in row["edges"]:
            struct.pack_into("<i", placed, field, destination - (start + field + 4))
        require(placed == image.body(start, size), f"placed model {start:#x}")


def instructions(image, start, end):
    require(image.fdes[start]["end"] == end, "FDE boundary")
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    code = {op.address: op for op in decoder.disasm(image.body(start, end-start), start)}
    require(sum(op.size for op in code.values()) == end-start, "decode extent")
    return code


def check(code, pc, *expected):
    for item in expected:
        op = code.get(pc)
        require(op is not None, f"instruction at {pc:#x}")
        if isinstance(item, int):
            require(op.mnemonic == "call" and op.op_str.startswith("qword ptr [rip ") and
                    pc + op.size + op.disp == item, f"slot at {pc:#x}")
        else:
            require(f"{op.mnemonic} {op.op_str}" == item, f"{pc:#x} expected {item}")
        pc += op.size
    return pc


def site(frame, begin, end, pad, action=0):
    start = frame["start"]
    hits = [row for row in frame["sites"] if start + row[0] < end and start + row[0] + row[1] > begin]
    require(hits == [(begin-start, end-begin, pad-start, action)], f"LSDA at {begin:#x}")
    if action:
        require(frame["filters"].get(action) == (-1,), "negative filter")


def route(code, frame, start, pointer, capacity, second, first_pad, last_pad, exit_pc):
    # Each row has two owned triples. Compare both instances against the same field offsets.
    direct = start == 0x5a36446
    first_end = start + 0x38
    next_guard = start + (0x50 if direct else 0x4c)
    after = second + 0x38
    for begin, end, pad, reg, offset in [(start, first_end, first_pad, pointer, 0x168),
                                         (second, after, last_pad, "r12" if direct else "r15", 0x180)]:
        finish = check(code, begin, f"mov {reg}, qword ptr [rsp + {offset:#x}]",
                       f"mov rdx, qword ptr [rsp + {offset+8:#x}]",
                       "lea rdi, [rsp + 0x2c0]", f"mov rsi, {reg}", GUARD,
                       "cmp byte ptr [rsp + 0x2c0], 1", f"jne {end:#x}",
                       "mov rdi, qword ptr [rsp + 0x2c8]", "mov rax, qword ptr [rdi]",
                       "call qword ptr [rax]")
        require(finish == end, "result join")
        site(frame, begin + 16, end, pad)
    finish = check(code, first_end, "mov rsi, qword ptr [rsp + 0x160]", "test rsi, rsi",
                   f"je {next_guard:#x}", f"mov rdi, {pointer}", "xor edx, edx",
                   FREE if direct else "call rbx")
    require(finish == next_guard, "first release")
    reload = [] if direct else ["mov r12, qword ptr [rsp + 0xe0]"]
    finish = check(code, next_guard, f"mov {capacity}, qword ptr [rsp + 0x178]",
                   f"cmp {capacity}, r12", *reload, f"je {exit_pc:#x}")
    require(finish == second, "optional sentinel")
    ptr = "r12" if direct else "r15"
    release = [f"test {capacity}, {capacity}", f"je {exit_pc:#x}", f"mov rdi, {ptr}",
               f"mov rsi, {capacity}", "xor edx, edx", FREE]
    finish = check(code, after, *release)
    if direct:
        require(finish == exit_pc, "normal exit")
    else:
        check(code, finish, f"jmp {exit_pc:#x}")
    cleanup = first_pad + 0x1b
    check(code, first_pad, "mov rbx, rax", "mov rsi, qword ptr [rsp + 0x160]",
          "test rsi, rsi", f"je {cleanup:#x}", f"mov rdi, {pointer}", "xor edx, edx",
          FREE, "lea rdi, [rsp + 0x178]", f"call {OPTIONAL:#x}", "jmp 0x5a39615", PANIC)
    site(frame, cleanup, cleanup + 13, cleanup + 18, 1)
    if not direct:
        check(code, last_pad, "jmp 0x5a39047")
        last_pad = 0x5a39047
    check(code, last_pad, "mov rbx, rax", release[0], "je 0x5a39615",
          *release[2:], "mov rdi, rbx", "call 0x63f0a50")


def verify(image):
    model(image)
    for slot, target in [(FREE, 0x635de30), (GUARD, 0x1502b80), (PANIC, 0x1680cab)]:
        require(image.slots[slot] == hex(target), f"binding {slot:#x}")
    worker = instructions(image, WORKER, 0x5a39623)
    pair = instructions(image, PAIR, 0x5a51a73)
    wf, pf = image.frame(WORKER), image.frame(PAIR)
    check(pair, 0x5a5198b, "mov rbx, rdi", "mov r14, qword ptr [rdi + 8]",
          "mov rdx, qword ptr [rdi + 0x10]", "lea rdi, [rsp + 8]", "mov rsi, r14", GUARD)
    check(pair, 0x5a519b5, "mov rsi, qword ptr [rbx]", "test rsi, rsi", "je 0x5a519c8",
          "mov rdi, r14", "xor edx, edx", FREE, "mov r14, qword ptr [rbx + 0x18]",
          "mov rax, r14", "neg rax", "jo 0x5a51a19", "mov r12, qword ptr [rbx + 0x20]",
          "mov rdx, qword ptr [rbx + 0x28]", "lea rdi, [rsp + 8]", "mov rsi, r12", GUARD)
    check(pair, 0x5a519fb, "test r14, r14", "je 0x5a51a19", "mov rdi, r12",
          "mov rsi, r14", "xor edx, edx")
    tail = pair[0x5a51a13]
    require(tail.mnemonic == "jmp" and tail.address + tail.size + tail.disp == FREE, "tail")
    site(pf, 0x5a51996, 0x5a519b5, 0x5a51a43)
    site(pf, 0x5a519dc, 0x5a519fb, 0x5a51a25)
    check(worker, 0x5a39608, "lea rdi, [rsp + 0x160]", f"call {PAIR:#x}",
          "mov rdi, rbx", "call 0x63f0a50", PANIC)
    load_free = worker[0x5a363dd]
    require(load_free.mnemonic == "mov" and load_free.op_str.startswith("rbx, qword ptr [rip ") and
            load_free.address + load_free.size + load_free.disp == FREE, "saved free")
    check(worker, 0x5a3640d, "movabs r12, 0x8000000000000000", "test rax, rax", "jne 0x5a37e53")
    # Across external calls rely on the SysV callee-saved register convention.
    for pc, op in worker.items():
        if (0x5a363e4 <= pc < 0x5a3640d or 0x5a36420 <= pc < 0x5a36446 or
                0x5a37e53 <= pc < 0x5a37f78):
            writes = {op.reg_name(reg) for reg in op.regs_access()[1]}
            require(writes.isdisjoint({"rbx", "ebx", "bx", "bh", "bl", "r12", "r12d", "r12w", "r12b"}),
                    f"preserved registers {pc:#x}")
    route(worker, wf, 0x5a36446, "r15", "r15", 0x5a364a3, 0x5a392b5, 0x5a391ee, 0x5a364ee)
    route(worker, wf, 0x5a37f78, "r14", "r14", 0x5a37fdd, 0x5a38fe4, 0x5a38fc8, 0x5a36630)
    lines = [f"Linux #115 {SHA256}", "placed pair 243 and optional 124 bytes",
             "inline rows cap,ptr,len +160,+168,+170 and +178,+180,+188 (hex)"]
    for begin, length, pad, action in wf["sites"]:
        if WORKER + pad in {0x5a392b5, 0x5a391ee, 0x5a38fe4, 0x5a38fc8, 0x5a39011, 0x5a392e2}:
            lines.append(f"LSDA {WORKER+begin:#x}..{WORKER+begin+length:#x} -> {WORKER+pad:#x} action {action}")
    for lo, hi in [(0x5a36446, 0x5a364ee), (0x5a37f78, 0x5a38031), (0x5a392b5, 0x5a392e8),
                   (0x5a391ee, 0x5a39210), (0x5a38fe4, 0x5a39017), (0x5a38fc8, 0x5a38fca),
                   (0x5a39047, 0x5a39069)]:
        lines.append(f"{lo:#x}..{hi:#x} {image.body(lo, hi-lo).hex()}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(verify(load()))
