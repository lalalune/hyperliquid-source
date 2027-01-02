#!/usr/bin/env python3
"""RE-004 #3913: re-derive the node #115 perp fill-side event evidence from the pinned binary.

Static: function extents, slot relocations, instruction bytes, the side-byte slot census in the
match step 0x23f5460 and the rip-relative census of the writer slot 0x64e5b40 and the two slots
called after it. Interpreted (chain.py): producers 0x276d4d0 / 0x5b02270 feeding processors
0x2419810 / 0x593a7a0 / 0x593b2f0, compared with records.json, plus one-byte controls.

Usage: python3 verify.py [--write]   (--write regenerates records.json)
MIT licensed. The node binary is only read, never executed.
"""

import json
import pathlib
import re
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402

x = chain.x
require = chain.require

# Function start -> unwind (FDE) end.
FDES = {
    0x23F5460: 0x23F64BC,  # perp match step: builds one 0x278-byte fill at rsp+0x618
    0x22EFEC0: 0x22F0275,  # side record builder (called with side 0 and 1)
    0x23EBEA0: 0x23F0A75,  # match loop (calls 0x23f5460 at 0x23ecf75 and 0x23ed07b)
    0x23EA310: 0x23EBE9F,  # operation (calls 0x23ebea0, then 0x276d4d0 at 0x23eb023)
    0x2C3CB80: 0x2C3CF30,  # wrapper: 0x23ea310 at 0x2c3cd21, then 0x2419810 at 0x2c3cd5b
    0x276D4D0: 0x276DFF9,  # event producer
    0x5B02270: 0x5B0303C,  # event producer twin
    0x2370C80: 0x2370D7A,  # fill slice clone (collect)
    0x294B130: 0x294B38A,  # fill clone loop (swaps +0x240/+0x248 with pshufd 0x4e at 0x294b2e6)
    0x4FCEF30: 0x4FCF18A,  # fill clone loop of 0x5b02270
    0x296D3C0: 0x296D7BE,  # side record clone
    0x50A8630: 0x50A8B07,  # side record clone of the twin
    0x2419810: 0x241A3C0,  # event processor
    0x593A7A0: 0x593B2E3,  # event processor twin (same exchange layout)
    0x593B2F0: 0x593BE33,  # event processor twin (DEX table at exchange +0x1338)
    0x44896F0: 0x448A362,  # volume writer behind slot 0x64e5b40
}

# R_X86_64_RELATIVE slot -> target.
SLOTS = {0x64E5B40: 0x44896F0, 0x64E5B48: 0x448A370, 0x64E5B50: 0x4487910}

# (va, bytes, llvm-objdump 18 text). Each is an instruction start inside the FDE named above.
BYTES = [
    # 0x22efec0: user offset side ? 0x14 : 0 into the users array at (*rsi); user stored at +0xf8.
    (0x22EFEE3, "31c0", "xorl %eax, %eax"),
    (0x22EFEE5, "85d2", "testl %edx, %edx"),
    (0x22EFEE7, "b914000000", "movl $0x14, %ecx"),
    (0x22EFEEC, "480f44c8", "cmoveq %rax, %rcx"),
    (0x22EFEF0, "488b06", "movq (%rsi), %rax"),
    (0x22EFEF3, "8b540810", "movl 0x10(%rax,%rcx), %edx"),
    (0x22F01E6, "0f1183f8000000", "movups %xmm0, 0xf8(%rbx)"),
    (0x22F01ED, "48c70301000000", "movq $0x1, (%rbx)"),
    # 0x23f5460: register roles; the one branch around the side-byte store sets status 2.
    (0x23F5534, "7439", "je 0x23f556f"),
    (0x23F556F, "c68424300b000002", "movb $0x2, 0xb30(%rsp)"),
    (0x23F5471, "4989ce", "movq %rcx, %r14"),
    (0x23F5474, "4889d5", "movq %rdx, %rbp"),
    (0x23F54A8, "4d89c5", "movq %r8, %r13"),
    # Taker side byte to rsp+0x17; taker user r13+0x60 to rsp+0x28.
    (0x23F553F, "410fb64574", "movzbl 0x74(%r13), %eax"),
    (0x23F5544, "88442417", "movb %al, 0x17(%rsp)"),
    (0x23F5548, "498d7d60", "leaq 0x60(%r13), %rdi"),
    (0x23F554C, "488d9df8000000", "leaq 0xf8(%rbp), %rbx"),
    (0x23F5553, "48897c2428", "movq %rdi, 0x28(%rsp)"),
    # Users pair at rsp+0x140: [taker user, resting user].
    (0x23F58F4, "488b4c2428", "movq 0x28(%rsp), %rcx"),
    (0x23F58F9, "0f1001", "movups (%rcx), %xmm0"),
    (0x23F58FC, "0f29842440010000", "movaps %xmm0, 0x140(%rsp)"),
    (0x23F5904, "8b4110", "movl 0x10(%rcx), %eax"),
    (0x23F5907, "89842450010000", "movl %eax, 0x150(%rsp)"),
    (0x23F590E, "488d95f8000000", "leaq 0xf8(%rbp), %rdx"),
    (0x23F5915, "0f1002", "movups (%rdx), %xmm0"),
    (0x23F5918, "0f11842454010000", "movups %xmm0, 0x154(%rsp)"),
    (0x23F5920, "8b4210", "movl 0x10(%rdx), %eax"),
    (0x23F5923, "89842464010000", "movl %eax, 0x164(%rsp)"),
    # Side 0 keeps that pair (0x23f59a3); otherwise users = [(%rdx) resting, (%rcx) taker].
    (0x23F592A, "807c241700", "cmpb $0x0, 0x17(%rsp)"),
    (0x23F592F, "7472", "je 0x23f59a3"),
    (0x23F5931, "8b4210", "movl 0x10(%rdx), %eax"),
    (0x23F593B, "f30f6f02", "movdqu (%rdx), %xmm0"),
    (0x23F5948, "f30f6f09", "movdqu (%rcx), %xmm1"),
    (0x23F59EE, "488d442470", "leaq 0x70(%rsp), %rax"),
    (0x23F59F3, "48898424a0000000", "movq %rax, 0xa0(%rsp)"),
    (0x23F5AA0, "31d2", "xorl %edx, %edx"),
    (0x23F5AA2, "e819a4efff", "callq 0x22efec0"),
    (0x23F5ABC, "ba01000000", "movl $0x1, %edx"),
    (0x23F5AC1, "e8faa3efff", "callq 0x22efec0"),
    # Fill at rsp+0x618: word 0 from the side-0 record (never 2), +0x260 = 0,
    # +0x268/+0x270 = exchange +0x60/+0x68, +0x274 = side byte.
    (0x23F5AC6, "488b9c24f8040000", "movq 0x4f8(%rsp), %rbx"),
    (0x23F5FD8, "4883fb02", "cmpq $0x2, %rbx"),
    (0x23F5FDC, "0f8456feffff", "je 0x23f5e38"),
    (0x23F5FEA, "48899c2418060000", "movq %rbx, 0x618(%rsp)"),
    (0x23F622A, "48c784247808000000000000", "movq $0x0, 0x878(%rsp)"),
    (0x23F6236, "498b4660", "movq 0x60(%r14), %rax"),
    (0x23F623A, "4889842480080000", "movq %rax, 0x880(%rsp)"),
    (0x23F6242, "418b4668", "movl 0x68(%r14), %eax"),
    (0x23F6246, "89842488080000", "movl %eax, 0x888(%rsp)"),
    (0x23F624D, "0fb6442417", "movzbl 0x17(%rsp), %eax"),
    (0x23F6252, "8884248c080000", "movb %al, 0x88c(%rsp)"),
    # 0x23ea310 (frame 0x6a8 + 6 pushes): the fills from 0x23ebea0 at rsp+0x158, the DEX
    # (table +0x7c8, count +0x7d0), the 33 bytes at rsp+0x2b0 and its stack argument
    # [rsp+0x6e0] go to the producer. No call between 0x23eafcd and 0x23eb023.
    (0x23EA31A, "4881eca8060000", "subq $0x6a8, %rsp"),
    (0x23EA8F3, "488dbc2458010000", "leaq 0x158(%rsp), %rdi"),
    (0x23EA90B, "e890150000", "callq 0x23ebea0"),
    (0x23EAF9B, "493b97d0070000", "cmpq 0x7d0(%r15), %rdx"),
    (0x23EAFA8, "4c69ea10050000", "imulq $0x510, %rdx, %r13"),
    (0x23EAFAF, "4d03afc8070000", "addq 0x7c8(%r15), %r13"),
    (0x23EAFCD, "488bb42460010000", "movq 0x160(%rsp), %rsi"),
    (0x23EAFD5, "488b942468010000", "movq 0x168(%rsp), %rdx"),
    (0x23EAFDD, "4488a424b0020000", "movb %r12b, 0x2b0(%rsp)"),
    (0x23EAFE5, "0f288424f0000000", "movaps 0xf0(%rsp), %xmm0"),
    (0x23EAFF5, "0f118424b1020000", "movups %xmm0, 0x2b1(%rsp)"),
    (0x23EAFFD, "0f118c24c1020000", "movups %xmm1, 0x2c1(%rsp)"),
    (0x23EB005, "488b8424e0060000", "movq 0x6e0(%rsp), %rax"),
    (0x23EB00D, "48890424", "movq %rax, (%rsp)"),
    (0x23EB011, "440fb6c5", "movzbl %bpl, %r8d"),
    (0x23EB015, "488d8c24b0020000", "leaq 0x2b0(%rsp), %rcx"),
    (0x23EB01D, "4c89ef", "movq %r13, %rdi"),
    (0x23EB020, "4531c9", "xorl %r9d, %r9d"),
    (0x23EB023, "e8a8243800", "callq 0x276d4d0"),
    # 0x2c3cb80: rsp+0x10 is the operation's stack argument; the 24-byte vector moves to
    # rsp+0x30 and goes to 0x2419810 with rsi = *[rsp+0x28] / 10,000 and rdx = rbx.
    (0x2C3CCF8, "488d442410", "leaq 0x10(%rsp), %rax"),
    (0x2C3CCFD, "48890424", "movq %rax, (%rsp)"),
    (0x2C3CD21, "e8ead57aff", "callq 0x23ea310"),
    (0x2C3CD26, "48b84b598638d6c56d34", "movabsq $0x346dc5d63886594b, %rax"),
    (0x2C3CD30, "4c8b7c2428", "movq 0x28(%rsp), %r15"),
    (0x2C3CD35, "49f727", "mulq (%r15)"),
    (0x2C3CD38, "488b442420", "movq 0x20(%rsp), %rax"),
    (0x2C3CD3D, "4889442440", "movq %rax, 0x40(%rsp)"),
    (0x2C3CD42, "0f10442410", "movups 0x10(%rsp), %xmm0"),
    (0x2C3CD47, "0f29442430", "movaps %xmm0, 0x30(%rsp)"),
    (0x2C3CD4C, "48c1ea0b", "shrq $0xb, %rdx"),
    (0x2C3CD50, "488d7c2430", "leaq 0x30(%rsp), %rdi"),
    (0x2C3CD55, "4889d6", "movq %rdx, %rsi"),
    (0x2C3CD58, "4889da", "movq %rbx, %rdx"),
    (0x2C3CD5B, "e8b0ca7dff", "callq 0x2419810"),
    # 0x276d4d0: marker staging (clone +0x274 at rsp+0x334 -> rsp+0xd) and the three events.
    (0x276D6E8, "0fb6842434030000", "movzbl 0x334(%rsp), %eax"),
    (0x276D6F0, "8844240d", "movb %al, 0xd(%rsp)"),
    (0x276D875, "0fb644240d", "movzbl 0xd(%rsp), %eax"),
    (0x276D87A, "888424b4050000", "movb %al, 0x5b4(%rsp)"),
    (0x276D899, "48c784243803000006000000", "movq $0x6, 0x338(%rsp)"),
    (0x276D8E2, "0fb6842434030000", "movzbl 0x334(%rsp), %eax"),
    (0x276D8EA, "8844240d", "movb %al, 0xd(%rsp)"),
    (0x276DA46, "0fb644240d", "movzbl 0xd(%rsp), %eax"),
    (0x276DA4B, "88842464080000", "movb %al, 0x864(%rsp)"),
    (0x276DAD3, "c68424c205000000", "movb $0x0, 0x5c2(%rsp)"),
    (0x276DB07, "48c784243803000008000000", "movq $0x8, 0x338(%rsp)"),
    (0x276DB50, "0fb6842434030000", "movzbl 0x334(%rsp), %eax"),
    (0x276DB58, "8844240d", "movb %al, 0xd(%rsp)"),
    (0x276DCB7, "0fb644240d", "movzbl 0xd(%rsp), %eax"),
    (0x276DCBC, "88842464080000", "movb %al, 0x864(%rsp)"),
    (0x276DD3E, "c68424c205000001", "movb $0x1, 0x5c2(%rsp)"),
    (0x276DD72, "48c784243803000008000000", "movq $0x8, 0x338(%rsp)"),
    # 0x5b02270 (event at rsp+0xe0): tag-6 marker and the two side bytes.
    (0x5B02995, "0fb6442440", "movzbl 0x40(%rsp), %eax"),
    (0x5B0299A, "8884245c030000", "movb %al, 0x35c(%rsp)"),
    (0x5B02C0B, "c684246a03000000", "movb $0x0, 0x36a(%rsp)"),
    (0x5B02E96, "c684246a03000001", "movb $0x1, 0x36a(%rsp)"),
    # Processors: tracker, DEX bound and table, side read, writer skip and writer call.
    (0x24198AA, "488d83d8070000", "leaq 0x7d8(%rbx), %rax"),
    (0x2419927, "4c3bb3d0070000", "cmpq 0x7d0(%rbx), %r14"),
    (0x2419934, "4c8babc8070000", "movq 0x7c8(%rbx), %r13"),
    (0x2419C2B, "440fb6b424ea080000", "movzbl 0x8ea(%rsp), %r14d"),
    (0x2419E15, "4c8bb424f0000000", "movq 0xf0(%rsp), %r14"),
    (0x2419E2F, "4983fe02", "cmpq $0x2, %r14"),
    (0x2419E3B, "0f8474010000", "je 0x2419fb5"),
    (0x2419EE5, "ff1555bc0c04", "callq *0x40cbc55(%rip) # 0x64e5b40"),
    (0x593A835, "488d83d8070000", "leaq 0x7d8(%rbx), %rax"),
    (0x593A8A7, "4c3bb3d0070000", "cmpq 0x7d0(%rbx), %r14"),
    (0x593A8B4, "4c8babc8070000", "movq 0x7c8(%rbx), %r13"),
    (0x593ABAB, "440fb6b424ea080000", "movzbl 0x8ea(%rsp), %r14d"),
    (0x593AE60, "ff15daacba00", "callq *0xbaacda(%rip) # 0x64e5b40"),
    (0x593B385, "488d8348130000", "leaq 0x1348(%rbx), %rax"),
    (0x593B3F7, "4c3bb340130000", "cmpq 0x1340(%rbx), %r14"),
    (0x593B404, "4c8bab38130000", "movq 0x1338(%rbx), %r13"),
    (0x593B6FB, "440fb6b424ea080000", "movzbl 0x8ea(%rsp), %r14d"),
    (0x593B9B0, "ff158aa1ba00", "callq *0xbaa18a(%rip) # 0x64e5b40"),
]

# Every disp8 [rsp+0x17] ModRM/SIB triple in 0x23f5460: modrm va -> (instruction va, opcode, role).
SIDE_SLOT = {
    0x23F5545: (0x23F5544, "88", "store from movzbl 0x74(%r13)"),
    0x23F5609: (0x23F5608, "32", "xorb 0x17(%rsp), %dl (reads)"),
    0x23F56B3: (0x23F56B1, "0fb6", "movzbl load"),
    0x23F5794: (0x23F5792, "0fb6", "movzbl load"),
    0x23F57D5: (0x23F57D3, "0fb6", "movzbl load"),
    0x23F592B: (0x23F592A, "80", "cmpb $0x0 (/7, reads)"),
    0x23F624F: (0x23F624D, "0fb6", "movzbl load for fill +0x274"),
    0x23F6359: (0x23F6358, "80", "cmpb $0x0 (/7, reads)"),
}
ALIAS_PATTERNS = {
    "lea disp8 0..0x17 off rsp": rb"[\x48\x4c]\x8d[\x44\x4c\x54\x5c\x64\x6c\x74\x7c]\x24[\x00-\x17]",
    "lea (%rsp)": rb"[\x48\x4c]\x8d[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x24",
    "mov %rsp, reg": rb"[\x48\x49]\x89[\xe0-\xe7]",
}

# rip-relative references (call/jmp through memory, 64-bit mov/lea) to the processor slots.
SLOT_REFS = {
    0x64E5B40: [0x2419EE5, 0x593AE60, 0x593B9B0],
    0x64E5B48: [0x2419FC8, 0x593AF11, 0x593BA61],
    0x64E5B50: [0x2419FDE, 0x593AF29, 0x593BA79],
}


def check_static(image):
    if len({va for va, _, _ in BYTES}) != len(BYTES):
        raise ValueError("duplicate BYTES fact address")
    for start, end in FDES.items():
        require(image.exact_fde(start) and image.fde(start) == (start, end), "FDE %#x" % start)
    relative = image.relative()
    for slot, target in SLOTS.items():
        require(relative.get(slot) == target, "slot %#x" % slot)
    owners = sorted(FDES.items())
    for va, data, _ in BYTES:
        raw = bytes.fromhex(data)
        require(bytes(image.blob[image.offset(va):image.offset(va) + len(raw)]) == raw, "bytes at %#x" % va)
        require(any(lo <= va and va + len(raw) <= hi for lo, hi in owners), "fact outside FDEs %#x" % va)
    lo, hi = 0x23F5460, FDES[0x23F5460]
    body = bytes(image.blob[image.offset(lo):image.offset(hi)])
    found = [lo + m.start() for m in re.finditer(rb"[\x44\x4c\x54\x5c\x64\x6c\x74\x7c]\x24\x17", body)]
    require(found == sorted(SIDE_SLOT), "side-byte slot census %s" % [hex(v) for v in found])
    for modrm, (insn, opcode, _) in SIDE_SLOT.items():
        op = bytes.fromhex(opcode)
        start = image.offset(insn)
        require(bytes(image.blob[start:start + len(op)]) == op and insn + len(op) == modrm, "slot op %#x" % insn)
    stores = [insn for insn, opcode, _ in SIDE_SLOT.values() if opcode == "88"]
    require(stores == [0x23F5544], "one store to rsp+0x17")
    for label, pattern in ALIAS_PATTERNS.items():
        require(not re.search(pattern, body), "alias pattern " + label)
    base, text = image.text_bytes()
    refs = {slot: [] for slot in SLOT_REFS}
    for pattern, disp_at, size in ((rb"\xff[\x15\x25]", 2, 6),
                                   (rb"[\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", 3, 7)):
        for m in re.finditer(pattern, text):
            at = m.start()
            disp = int.from_bytes(text[at + disp_at:at + disp_at + 4], "little", signed=True)
            target = base + at + size + disp
            if target in refs:
                refs[target].append(base + at)
    for slot, sites in SLOT_REFS.items():
        require(sorted(refs[slot]) == sites, "slot %#x references %s" % (slot, [hex(v) for v in refs[slot]]))
    rows = x.decode_range(image, 0x23EAFCD, 0x23EB023)
    require(len(rows) == 13 and not any(row.op.startswith("call") for row in rows), "no call before the producer")
    # The magic divides by 10,000: floor(n * M / 2**75) == n // 10_000 on these probes.
    magic = 0x346DC5D63886594B
    for n in (0, 9_999, 10_000, 19_999, 20_000, 123_456_789, 2**64 - 1):
        require((n * magic) >> 75 == n // 10_000, "divide-by-10000 magic")
    return {"fdes": len(FDES), "slots": len(SLOTS), "byte_facts": len(BYTES), "side_slot_refs": len(found),
            "slot_refs": {"%#x" % slot: ["%#x" % v for v in sites] for slot, sites in SLOT_REFS.items()}}


def main():
    began = time.time()
    image = x.load_image(x.BINARY, chain.SHA)
    static = check_static(image)
    records, coverage, controls = chain.check(image)
    path = HERE / "records.json"
    text = json.dumps({"target_sha256": chain.SHA, "cases": [c[0] for c in chain.CASES], "records": records,
                       "coverage": coverage, "controls": controls}, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        path.write_text(text)
    require(path.read_text() == text, "records.json differs from the interpretation")
    writer_calls = sum(1 for pair in records.values() for case in pair.values()
                       for call in case["calls"] if call[0] == "writer")
    print("target", chain.SHA)
    print("static:", json.dumps(static, sort_keys=True))
    print("interpreted pairs:", ", ".join(records), "| cases:", len(chain.CASES), "| writer calls:", writer_calls)
    print("coverage (distinct instructions executed):", json.dumps(coverage, sort_keys=True))
    changed = [row for row in controls if not row.get("masked")]
    print("controls: %d/%d changed at least one case; %d masked control(s) changed nothing" % (
        len(changed), len(chain.CONTROLS), len(controls) - len(changed)))
    for row in controls:
        print("  %s %s %s: %s -> %s" % (row["pair"], row["address"], row["patch"], row["label"],
                                        "masked, records identical" if row.get("masked")
                                        else "%d failing case(s)" % len(row["failed"])))
    print("records.json matches; %.1f s" % (time.time() - began))


if __name__ == "__main__":
    main()
