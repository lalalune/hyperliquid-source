"""Static bridge from the two Rust objects into archive admission."""
import struct

from pair import A, B, places, require, sha
from resolve import ADMIT


def anchors(t, a, body, expected):
    by_offset = {q.address-a: q for q in t.disassemble(a, body)}
    selected = {}
    for offset, instruction in expected.items():
        op = by_offset[offset]
        text = f"{op.mnemonic} {op.op_str}".rstrip()
        require(text == instruction, f"{a:#x}+{offset:x} {text}")
        selected[hex(offset)] = text
    return dict(start=a, size=len(body), sha256=sha(body), instructions=selected)


def transactions(t, collect):
    slot = places(t, collect)[229]
    a = t.relative[slot]
    body = t.body(a)
    table = places(t, a)[95]
    require(t.section(table)["name"] == ".rodata", "variant jump table")
    starts = [table+v-a for v in struct.unpack("<5i", t.read(table, 20))]
    tail = 0xff2
    blocks = sorted(starts+[tail])
    expected = {0x11: "mov qword ptr [rsp + 0x48], rdi", 0x1d: "mov rax, qword ptr [rsi]",
                0x63: "movsxd rdx, dword ptr [rcx + rax*4]", 0x67: "add rdx, rcx",
                0x9d: "jmp rdx"}
    require(len(set(starts)) == 5 and blocks[0] == 0x9f, "five distinct variant heads")
    variants = []
    for tag, start in enumerate(starts):
        end = blocks[blocks.index(start)+1]
        insns = t.disassemble(a+start, body[start:end])
        restore, = [op.address-a for op in insns if op.mnemonic == "mov" and
                    op.op_str == "rbx, qword ptr [rsp + 0x48]"]
        if end != tail:
            expected[insns.pop().address-a] = f"jmp {a+tail:#x}"
        st, value = [i.address-a for i in insns[-2:]]
        require(restore < st < value < end, "return object")
        if tag == 0:
            expected[st] = "xorps xmm0, xmm0"
            expected[value] = "movaps xmmword ptr [rbx], xmm0"
        else:
            expected[st] = "mov qword ptr [rbx + 8], 0"
            expected[value] = f"mov qword ptr [rbx], {tag}"
        variants.append(dict(tag=tag, entry=a+start, writes=[a+st, a+value], ends=a+end))
    return dict(anchors(t, a, body, expected), slot=slot, jump_table=table, tags=variants)


def verify(t, bodies):
    # Check entry through both MessagePack arms independently of the subjects.
    for caller, callee, expected in (
            (0x2698f40, 0x26985d0, [(0x2698fc4, 0x26985d0)]),
            (0x26985d0, 0x1968f20, [(0x2698618, 0x1968f20)]),
            (0x1968f20, ADMIT, [(0x19693ee, 0x64e25a8), (0x1969b95, 0x64e25a8)])):
        edges = [(q.address, dest) for q, dest in t.external(caller).values()
                 if q.mnemonic == "call" and t.relative.get(dest, dest) == callee]
        require(edges == expected, "archive read chain")
        print("entry", hex(caller), "to", hex(callee), "at", *(hex(pc) for pc, _ in edges))

    collect = t.proof["conversion"]["collect"]
    return dict(
        conversion=anchors(t, A, bodies[A], {
            0x1e: "mov edx, 0x300", 0x29: "mov rax, qword ptr [r14 + 0x320]",
            0x30: "mov rcx, qword ptr [r14 + 0x328]", 0x37: "lea r15, [r14 + 0x338]",
            0x4c: "imul rdx, qword ptr [r14 + 0x330], 0x130", 0x78: f"call {collect:#x}",
            0x7d: "lea rax, [r14 + 0x350]", 0x88: "mov qword ptr [rsp + 0x28], rcx",
            0x91: "movups xmmword ptr [rsp + 0x18], xmm0",
            0x99: "movaps xmmword ptr [rsp + 0x30], xmm0", 0xa2: "mov qword ptr [rsp + 0x40], rax",
            0xd0: "movups xmm0, xmmword ptr [r14 + 0x300]", 0xd8: "movups xmm1, xmmword ptr [r14 + 0x310]",
            0xf0: "mov qword ptr [rsp + 0x370], 2", 0xfc: "mov byte ptr [rsp + 0x378], 1",
            0x125: "movups xmmword ptr [rbx + 0x319], xmm1",
            0x12c: "movups xmmword ptr [rbx + 0x309], xmm0",
            0x159: "movups xmmword ptr [rbx + 0x330], xmm0",
            0x17a: "mov qword ptr [rbx + 0x370], rax",
            0x181: "mov qword ptr [rbx + 0x300], 2", 0x18c: "mov byte ptr [rbx + 0x308], 1"}),
        collect=anchors(t, collect, t.body(collect), {
            0xd0: "mov edx, 0x130", 0xdb: "call rbx", 0xe9: "add r15, 0x130",
            0xf0: "mov edx, 0x150", 0xfb: "call rbx", 0x100: "add r14, 0x150"}),
        transactions=transactions(t, collect),
        caller=anchors(t, ADMIT, t.body(ADMIT), {
            0xd: "lea rdi, [rsp + 0xd0]", 0x1b: "mov rax, qword ptr [rsp + 0x3d0]",
            0x23: "cmp rax, 2", 0x2d: "movdqu xmm0, xmmword ptr [rsp + 0x3d9]",
            0x36: "movdqu xmm1, xmmword ptr [rsp + 0x3e9]", 0x7c: "cmp eax, 0xffff",
            0x81: "jne 0x41d5f85", 0x87: "mov rsi, qword ptr [rsp + 0x420]",
            0x8f: "mov rdx, qword ptr [rsp + 0x428]", 0x9f: f"call {B:#x}",
            0xa4: "mov rsi, qword ptr [rsp + 0x408]", 0xac: "mov rdx, qword ptr [rsp + 0x410]",
            0xbc: "mov r14, qword ptr [rsp + 0x430]", 0xca: "jo 0x41d5e76",
            0xcc: "mov rsi, qword ptr [rsp + 0x438]", 0xd4: "mov rdx, qword ptr [rsp + 0x440]"}),
        ommers=anchors(t, B, bodies[B], {
            0x11: "test rdx, rdx", 0x14: f"je {B+0xcf:#x}",
            0x38: "shl rdx, 8", 0x3c: "lea r13, [rdx + rdx*2]",
            0x6f: f"jb {B+0x203:#x}", 0x75: "add r12, rcx", 0x78: f"jb {B+0x212:#x}",
            0x7e: "add r15, 0x300", 0x8e: "cmp r12, 0x38", 0x92: f"jae {B+0xe9:#x}",
            0xb0: "or r12b, 0xc0", 0xec: "bswap rax", 0x196: "mov rdx, r15",
            0x199: "call rbp", 0x19b: "add r14, 0x300", 0x1bf: "lea rsi, [rsp + 0x20]"}))
