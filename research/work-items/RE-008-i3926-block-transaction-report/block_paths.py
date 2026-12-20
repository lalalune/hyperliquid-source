"""Trace the batch projection from the #115 step through the writer and disposal."""
from hashlib import sha256
import importlib.util
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "listener_paths", HERE.parent / "RE-012-i3911-gossip-flag-writers/flow.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

STEP, GATHER, WRITER = 0x2E098E0, 0x23800B0, 0x25EE1D0
LABEL = b"handle_blocks_and_txs"


def callers(r, require):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    for a, length in ((STEP, 30816), (GATHER, 522), (WRITER, 2353)):
        data = r.body(a)
        frame = {op.address: op for op in md.disasm(data, a)}
        require(sum(op.size for op in frame.values()) == len(data) == length, "frame")
        ins.update(frame)

    def expect(at, *lines):
        for line in lines:
            op = ins[at]
            require(op.mnemonic + " " + op.op_str == line, f"operand {at:#x}")
            at += op.size

    # The input slice ends at start + count * 432. The gathering call
    # receives the output header address, start pointer and end pointer.
    start, stop = 0x2E0BBE5, 0x2E0BDCD
    path = flow.path(ins, start, stop)
    ops = {op.address: op for op in path}
    expect(start, "mov r15, qword ptr [rsp + 0x9a8]", "mov qword ptr [rsp + 0x10], rax",
           "imul r13, rax, 0x1b0", "add r13, r15", "lea r12, [rsp + 0x918]",
           "mov rdi, r12", "mov rsi, r15", "mov rdx, r13", "call 0x23800b0",
           "lea rdi, [rsp + 0x3a0]")
    for pc, slot, target in ((0x2E0BC1A, 0x64E0990, 0x1629690),
                             (0x2E0BC8A, 0x64E0F80, 0x1546570)):
        op = ops[pc]
        require(op.bytes[:2] == b"\xff\x15" and r.destination(op.bytes, pc, 2) == slot and
                r.dyn[slot] == target, "clock slot")
    op = ops[0x2E0BC49]
    require(op.mnemonic == "lea" and op.op_str.startswith("rdx, [rip") and
            r.destination(op.bytes, op.address, 3) == 0x61721F and
            r.read(0x61721F, len(LABEL)) == LABEL, "label")
    expect(0x2E0BC50, "mov qword ptr [rsp + 0x230], rdx", "mov qword ptr [rsp + 0x238], 0x15",
           "mov qword ptr [rsp + 0x240], r12")
    expect(0x2E0BDC5, "lea rdx, [rsp + 0x220]", "call 0x25ee1d0")
    for op in path:
        if 0x2E0BC0D < op.address < 0x2E0BC64:
            require(not {"r12", "r12d", "r12w", "r12b"} & flow.writers(op), "vector pointer")
        if op.address > 0x2E0BC64:
            require(not any(flow.direct_store(op, "rsp", i) for i in range(0x220, 0x248)),
                    "record overwritten")

    # Four parallel pointers, then the scalar remainder. Other fields
    # of the inner entry are absent from this projection.
    expect(0x2380125, "add r13, rsi", "add r13, 0x190", "mov rcx, rbp", "shl rcx, 5",
           "mov qword ptr [r15 + rcx], r13", "mov qword ptr [r15 + rcx + 8], rbx",
           "mov qword ptr [r15 + rcx + 0x10], rax", "mov qword ptr [r15 + rcx + 0x18], rbx")
    expect(0x2380155, "imul r13, rbp, 0x1b0", "mov rbx, qword ptr [rsi + r13 + 0x10]",
           "test rbx, rbx", "je 0x2380120", "mov r14, qword ptr [rsi + r13 + 8]")
    expect(0x2380185, "cmp rbx, 4")
    expect(0x23801F2, "movdqu xmmword ptr [rax + rdx*8], xmm3", "paddq xmm3, xmm5",
           "movdqu xmmword ptr [rax + rdx*8 + 0x10], xmm3", "add rdx, 4")
    expect(0x2380213, "lea rdx, [rcx + rcx*4]", "lea rdx, [r14 + rdx*8]")
    expect(0x2380220, "mov qword ptr [rax + rcx*8], rdx", "inc rcx", "add rdx, 0x28")
    expect(0x25EE2FB, "mov rbx, qword ptr [r12 + 0x20]")
    expect(0x25EE318, "mov r14, qword ptr [rbx + 8]", "mov r12, qword ptr [rbx + 0x10]")
    expect(0x25EE3AC, "mov rdx, qword ptr [rbx]")
    expect(0x25EE43D, "mov r14, qword ptr [rbx + 0x10]", "mov r15, qword ptr [rbx + 0x18]")
    expect(0x25EE496, "mov rdx, qword ptr [r14]")
    expect(0x25EE574, "add rbx, 0x20")
    expect(0x25EE5B0, "shl r15, 3", "mov ebx, 8")
    expect(0x25EE5C0, "mov r12, qword ptr [r14 + rbx]")
    expect(0x25EE66E, "add rbx, 8", "cmp r15, rbx")

    # Separate spot checks on the later dispatch arms. The header can be
    # absent. A present one is passed alongside the same final 32 bytes to
    # register_block. The item consumer also reads the word after its key.
    expect(0x2E0BE5E, "lea rcx, [rbp + 0x1b0]")
    expect(0x2E0BE74, "cmp qword ptr [rbp + 0x18], rax", "jne 0x2e0c279")
    expect(0x2E0BE83, "add rbp, 0x190")
    expect(0x2E0C757, "movups xmm0, xmmword ptr [r15 + 0x190]",
           "movdqu xmm1, xmmword ptr [r15 + 0x1a0]", "movdqa xmmword ptr [rsp + 0x8f0], xmm1",
           "movaps xmmword ptr [rsp + 0x8e0], xmm0")
    expect(0x2E0C781, "movdqu xmm0, xmmword ptr [r15 + 8]", "lea rcx, [rsp + 0x8d0]",
           "movdqu xmmword ptr [rcx], xmm0")
    expect(0x2E0C860, "lea rdx, [rsp + 0x8e0]", "mov rcx, r14", "call 0x2e1da10")
    expect(0x2E0CACE, "mov r12, qword ptr [rsp + 0x8d0]", "mov rax, qword ptr [rsp + 0x8d8]",
           "lea rcx, [rax + rax*4]", "lea rcx, [r12 + rcx*8]")
    expect(0x2E0CB2B, "lea rdx, [r12 + 0x28]", "mov qword ptr [rsp + 0x498], rdx",
           "mov rax, qword ptr [r12 + 0x20]")
    expect(0x2E0CB4B, "movups xmm0, xmmword ptr [r12]", "movups xmm1, xmmword ptr [r12 + 0x10]")
    expect(0x2E0DD00, "mov rbx, qword ptr [rsp + 0x928]")
    expect(0x2E0DD0D, "mov r14, qword ptr [rsp + 0x920]", "add r14, 0x10")
    expect(0x2E0DD30, "add r14, 0x20")
    expect(0x2E0DD42, "mov rdi, qword ptr [r14]", "shl rsi, 3")
    expect(0x2E0DD5D, "mov rdi, qword ptr [rsp + 0x920]", "shl rsi, 5")
    print("batch path", hex(start), hex(stop), len(path), LABEL.decode())
    return [dict(caller=STEP, gather=GATHER, record=WRITER, call=stop, label=LABEL.decode(),
                 start=start, steps=len(path), sha256=sha256(b"".join(i.bytes for i in path)).hexdigest())]
