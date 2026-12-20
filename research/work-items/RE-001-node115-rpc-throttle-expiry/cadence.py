#!/usr/bin/env python3
"""Trace the second cadence gate, request timestamps and diagnostic fields in #115."""
import struct

import capstone as cs

from verify import DIGEST, TARGET, Image, dynamic_symbol, eh_frame_records, require, sha

INIT = 0x2E1B6B0
VOTE = 0x2E07A00
REQUEST = 0x2E20050
OWNER = 0x2E098E0
GATE = 0x154CE40
REPORT = 0x25EDBB0
RANGE = 0x27860C0


def main():
    data = TARGET.read_bytes()
    require(sha(data) == DIGEST, "wrong #115 image")
    print("Linux x86-64 node #115", DIGEST)
    image = Image(data)
    relocations = image.relocs()
    _, fdes = eh_frame_records(data, image.sections)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ops = {}
    for start in (INIT, VOTE, REQUEST, OWNER, GATE, REPORT, RANGE):
        frame, = [row for row in fdes if row["start"] == start]
        raw = image.get(start, frame["end"]-start)
        code = list(md.disasm(raw, start))
        require(sum(i.size for i in code) == len(raw), "incomplete decode")
        ops.update((i.address, i) for i in code)
        print(f"{start:#x}..{frame['end']:#x}", len(raw), sha(raw))

    def expect(pc, *lines):
        for line in lines:
            op = ops[pc]
            require(f"{op.mnemonic} {op.op_str}" == line, f"operand at {pc:#x}")
            print(f"  {pc:#x} {op.bytes.hex()} {line}")
            pc += op.size

    def rip(pc, mnemonic, dest):
        op = ops[pc]
        require(op.mnemonic == mnemonic and "[rip" in op.op_str and
                pc + op.size + op.disp == dest, f"reference at {pc:#x}")
        print(f"  {pc:#x} {op.bytes.hex()} {mnemonic} via {dest:#x}")

    # Both timers are built together. The map and timer offsets are relative
    # to the mempool at state +0xb8, not the start of the outer state.
    expect(0x2E1C56F, "movabs rax, 0x404e000000000000",
           "mov qword ptr [rsp + 0x948], rax", "mov dword ptr [rsp + 0x950], 0",
           "mov qword ptr [rsp + 0x960], rax", "mov dword ptr [rsp + 0x968], 0")
    seconds, = struct.unpack("<d", ops[0x2E1C56F].bytes[2:])
    expect(0x2E1CC34, "lea rdi, [rsp + 0xdd8]", "lea rsi, [rsp + 0x670]", "mov edx, 0x308")
    rip(0x2E1CC49, "mov", 0x64DF508)
    expect(0x2E1CC50, "call r14")
    expect(0x2E1CF58, "lea rsi, [rsp + 0xd20]", "mov edx, 0xbd8", "mov rdi, rbx")
    rip(0x2E1CF68, "call", 0x64DF508)
    info, _, _ = relocations[0x64DF508]
    require(info & 0xFFFFFFFF == 6 and dynamic_symbol(image, info)["name"] == "memcpy", "state copy")
    base = ops[0x2E1CC34].disp - ops[0x2E1CF58].disp
    relative = ops[0x2E1C58C].disp - ops[0x2E1CC3C].disp
    require(0 <= relative and relative+20 <= ops[0x2E1CC44].operands[1].imm, "timer outside copy")
    require(base == 0xB8 and base+relative == 0x3A8 and seconds == 60, "second period")
    print(f"Mempool {base:#x} timer {base+relative:#x} period {seconds} s")

    # Entry +0x20 is the accepted request clock. Completion writes +0x2c.
    expect(0x2E07F88, "lea rsi, [rbx + 0xb8]", "mov r8d, 3", "call 0x2e20050")
    expect(0x2E20079, "mov rax, qword ptr [rsi + 0x2c8]", "mov qword ptr [rsp + 0xf0], rax")
    expect(0x2E200A7, "mov r14, qword ptr [rsi + 0x228]", "mov rax, qword ptr [rsi + 0x240]")
    expect(0x2E204F9, "mov ebp, dword ptr [r12 + 0x2c]")
    expect(0x2E206AC, "cmp byte ptr [r12 + 0x38], 0", "jne 0x2e2096c",
           "mov rax, qword ptr [rsp + 0xf0]", "mov qword ptr [r12], rax",
           "mov rax, qword ptr [rbx]", "mov qword ptr [r12 + 0x20], rax",
           "mov eax, dword ptr [rbx + 8]", "mov dword ptr [r12 + 0x28], eax",
           "mov byte ptr [r12 + 0x38], 1")
    expect(0x2E0A925, "mov byte ptr [rax + 0x38], 0", "mov rcx, qword ptr [rsp + 0x220]",
           "mov qword ptr [rax + 0x2c], rcx")
    expect(0x2E0B157, "mov byte ptr [rsi + 0x38], 0", "mov rax, qword ptr [rsp + 0x908]",
           "mov qword ptr [rsi + 0x2c], rax")

    # The preceding statistics timer uses +0x390. Skipping it still reaches
    # the independent decision at +0x3a8.
    expect(0x2E0F4B3, "lea rdi, [rax + 0x390]")
    expect(0x2E0F4CD, "je 0x2e0f94e")
    expect(0x2E0F969, "lea rdi, [rax + 0x3a8]")
    rip(0x2E0F986, "call", 0x64E0008)
    require(relocations[0x64E0008][:2] == (8, GATE), "cadence destination")
    expect(0x2E0F98C, "test al, al", "je 0x2e0ffc8")
    expect(0x154CE54, "mov ebp, dword ptr [rdi + 8]", "test ebp, ebp", "je 0x154cfbe")
    expect(0x154CE72, "movsd xmm0, qword ptr [rbx]")
    for pc, slot, dest in ((0x154CE88, 0x64E0F70, 0x15ED960),
                           (0x154CEE3, 0x64E0F78, 0x162A9A0),
                           (0x154CF4F, 0x64E0AA0, 0x16290D0)):
        rip(pc, "call", slot)
        require(relocations[slot][:2] == (8, dest), "deadline helper")
    rip(0x154CF86, "lea", 0x4679D0)
    fallback = struct.unpack("<iII", image.get(0x4679D0, 12))
    require(fallback == (0x7FFFD6DE, 86399, 999999999), "deadline fallback")
    expect(0x154CF74, "cmp dword ptr [r15], r13d", "setl dl", "je 0x154cfa3", "jmp 0x154cfba")
    expect(0x154CF9B, "cmp dword ptr [r15], r13d", "setl dl", "jne 0x154cfba",
           "mov edx, dword ptr [rsp + 0xc]", "cmp dword ptr [rcx], edx", "setb dl",
           "jne 0x154cfba", "mov ecx, dword ptr [rsp + 8]", "cmp dword ptr [rax], ecx",
           "jb 0x154cfbe", "xor eax, eax", "jmp 0x154cfd1", "test dl, dl", "je 0x154cfb6",
           "add rbx, 8", "mov eax, dword ptr [r14 + 8]", "mov dword ptr [rbx + 8], eax",
           "mov rax, qword ptr [r14]", "mov qword ptr [rbx], rax", "mov al, 1")

    # The two counts bracket the flat or tree removal. The third field
    # points into the collected 40-byte ranges, including the empty case.
    expect(0x2E0F998, "lea r15, [rdx + 0x2e0]", "lea rbx, [rdx + 0x2f8]",
           "mov r13, qword ptr [rdx + 0x2f8]")
    require(ops[0x2E200A7].disp + base == ops[0x2E0F998].disp and
            ops[0x2E200AE].disp + base == ops[0x2E0F99F].disp, "map and count")
    expect(0x2E0F9E1, "lea rbp, [rsp + 0x3a0]")
    expect(0x2E0FA75, "call 0x24c1e90")
    expect(0x2E0FBC3, "mov r14, r13")
    expect(0x2E0FC16, "call 0x239be50")
    expect(0x2E0FCAB, "mov r13, r14", "lea rbp, [rsp + 0x3a0]")
    expect(0x2E0FD97, "mov r14, qword ptr [rbx]")
    rip(0x2E0FDDF, "lea", 0x6172BA)
    require(image.get(0x6172BA, 27) == b"Pruned rpc request throttle", "diagnostic label")
    expect(0x2E0FDE6, "mov qword ptr [rsp + 0x230], rdx", "mov qword ptr [rsp + 0x238], 0x1b",
           "mov qword ptr [rsp + 0x240], r13", "mov qword ptr [rsp + 0x248], r14",
           "mov qword ptr [rsp + 0x250], rbp")
    expect(0x2E0FF53, "lea rdx, [rsp + 0x220]", "mov rdi, r15", "call 0x25edbb0")
    for pc, off in ((0x25EDCFB, 32), (0x25EDD5D, 40), (0x25EDDC3, 48)):
        expect(pc, f"mov rbx, qword ptr [r12 + {off:#x}]")
    expect(0x25EDE13, "call 0x27860c0")
    expect(0x25EDE2C, "add r12, 0x28")
    expect(0x25EDE67, "call 0x27860c0")
    expect(0x27860F7, "lea rcx, [rbx + 0x20]")
    expect(0x278612E, "mov rcx, rbx", "call 0x2599420")
    for pc, dest, label in ((0x27860FB, 0x5F72D0, b"after_round"),
                            (0x278611D, 0x455420, b"until_block_hash")):
        rip(pc, "lea", dest)
        require(image.get(dest, len(label)) == label, "range label")
    print("Verified request and completion clocks, strict sweep gate, counts and range layout")


if __name__ == "__main__":
    main()
