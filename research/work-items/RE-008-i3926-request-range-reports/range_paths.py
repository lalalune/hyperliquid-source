"""Follow accepted requests and request book prunes into their #115 line writers."""
from hashlib import sha256
import importlib.util
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "listener_paths", HERE.parent / "RE-012-i3911-gossip-flag-writers/flow.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

# Caller, length, UTC, label load, text, rollover, tuple base, call, writer.
SITES = (
    (0x2E20050, 2734, 0x2E206FA, 0x2E20722, 0x6172D5, "Making request",
     0x2E20763, 0x90, 0x2E20880, 0x25EBDB0),
    (0x2E098E0, 30816, 0x2E0FDB0, 0x2E0FDDF, 0x6172BA, "Pruned rpc request throttle",
     0x2E0FE2B, 0x220, 0x2E0FF5E, 0x25EDBB0),
)


def callers(r, require):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    rows = []
    for caller, size, utc, load, label, text, rollover, base, call, writer in SITES:
        data = r.body(caller)
        frame = {op.address: op for op in md.disasm(data, caller)}
        require(sum(op.size for op in frame.values()) == len(data) == size, "caller frame")
        ins.update(frame)
        path = flow.path(frame, utc, call)
        ops = {op.address: op for op in path}
        for pc, slot, goal in ((utc, 0x64E0990, 0x1629690), (rollover, 0x64E0F80, 0x1546570)):
            op = ops[pc]
            require(op.bytes[:2] == b"\xff\x15" and r.destination(op.bytes, pc, 2) == slot and
                    r.dyn[slot] == goal, "clock slot")
        i = ops[load]
        require(i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip") and
                r.destination(i.bytes, load, i.size-4) == label and
                r.read(label, len(text)) == text.encode(), "label")
        require(path[-3].mnemonic == "lea" and path[-3].op_str == f"rdx, [rsp + {base:#x}]" and
                path[-1].bytes[0] == 0xE8 and r.destination(path[-1].bytes, call, 1) == writer,
                "line call")
        # Once rollover starts, neither normal branch of this sample should
        # build a second tuple over the fields we are tracking.
        width = 48 if writer == 0x25EBDB0 else 56
        for op in path:
            if op.address >= rollover:
                require(not any(flow.direct_store(op, "rsp", pos)
                                for pos in range(base, base+width)), "record overwritten")
        print("request path", hex(caller), hex(call), hex(writer), text, len(path))
        rows.append(dict(caller=caller, utc=utc, rollover=rollover, base=base, call=call,
                         writer=writer, label_address=label, label=text, steps=len(path),
                         path_sha256=sha256(b"".join(i.bytes for i in path)).hexdigest()))

    def expect(at, *lines):
        for line in lines:
            op = ins[at]
            require(op.mnemonic + " " + op.op_str == line, f"operand {at:#x}")
            at += op.size

    expect(0x2E20061, "mov dword ptr [rsp + 0x74], r8d")
    expect(0x2E20079, "mov rax, qword ptr [rsi + 0x2c8]", "mov qword ptr [rsp + 0xf0], rax",
           "mov qword ptr [rsp + 0x120], rax", "movups xmm0, xmmword ptr [rcx]",
           "movups xmm1, xmmword ptr [rcx + 0x10]", "movaps xmmword ptr [rsp + 0x100], xmm0",
           "movaps xmmword ptr [rsp + 0x110], xmm1")
    # The reason collection is at entry+8. The lookup scans byte keys
    # and can bypass insertion on equality before either suppression test.
    expect(0x2E2042E, "call 0x24240b0", "mov r12, rax", "mov rax, qword ptr [rax + 8]",
           "mov r15, r12", "add r15, 8", "test rax, rax", "je 0x2e204c0")
    expect(0x2E2044B, "movzx edx, byte ptr [rsp + 0x74]")
    expect(0x2E2047A, "movzx r9d, byte ptr [rax + rsi + 0xd]", "cmp rdx, r9")
    expect(0x2E2049B, "test edi, edi", "je 0x2e204f4")
    expect(0x2E204C2, "mov qword ptr [rsp + 0x10], r15")
    expect(0x2E204DA, "mov eax, dword ptr [rsp + 0x74]", "mov byte ptr [rsp + 0x30], al",
           "lea rdi, [rsp + 0x90]", "lea rsi, [rsp + 0x10]", "call 0x26d92b0")
    expect(0x2E206A6, "jne 0x2e2096c", "cmp byte ptr [r12 + 0x38], 0", "jne 0x2e2096c",
           "mov rax, qword ptr [rsp + 0xf0]", "mov qword ptr [r12], rax")
    expect(0x2E206D4, "mov byte ptr [r12 + 0x38], 1")
    expect(0x2E20729, "mov qword ptr [rsp + 0xa0], rdx", "mov qword ptr [rsp + 0xa8], 0xe",
           "mov qword ptr [rsp + 0xb0], r14", "mov qword ptr [rsp + 0xb8], r15")
    for start in (0x2E20409, 0x2E20675):
        expect(start, "lea r14, [rsp + 0x100]")
    for pc, op in ins.items():
        if 0x2E20441 <= pc < 0x2E20745:
            require(not set(flow.ALIASES["r15"]) & flow.writers(op), "changed set pointer")

    # Before and after counts include completed requests too. Both removal
    # paths populate the same range list on the stack.
    expect(0x2E0F998, "lea r15, [rdx + 0x2e0]", "lea rbx, [rdx + 0x2f8]",
           "mov r13, qword ptr [rdx + 0x2f8]")
    expect(0x2E0F9E1, "lea rbp, [rsp + 0x3a0]")
    expect(0x2E0FA75, "call 0x24c1e90")
    expect(0x2E0FBC3, "mov r14, r13")
    expect(0x2E0FC16, "call 0x239be50")
    expect(0x2E0FCAB, "mov r13, r14", "lea rbp, [rsp + 0x3a0]")
    expect(0x2E0FD97, "mov r14, qword ptr [rbx]")
    expect(0x2E0FDE6, "mov qword ptr [rsp + 0x230], rdx", "mov qword ptr [rsp + 0x238], 0x1b",
           "mov qword ptr [rsp + 0x240], r13", "mov qword ptr [rsp + 0x248], r14",
           "mov qword ptr [rsp + 0x250], rbp")
    return rows
