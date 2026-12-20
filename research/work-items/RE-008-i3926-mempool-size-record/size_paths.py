"""Bind the two mempool timers, six count labels and primary-map projection."""
from hashlib import sha256
import importlib.util
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "listener_paths", HERE.parent / "RE-012-i3911-gossip-flag-writers/flow.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

STEP = 0x2E098E0
GATHER = 0x2346B80
WRITER = 0x25F51F0
SORT = 0x26D4280
GATE = 0x154CE40
# Label load, literal, record offset excluding the clock, name and source register.
LABELS = (
    (0x2E0F654, 0x6171FD, 0, "Size stats", None),
    (0x2E0F669, 0x6171CA, 16, "committed_tx_hashes", "r15"),
    (0x2E0F683, 0x6171DD, 40, "proposable_txs", "rbx"),
    (0x2E0F6A3, 0x450600, 64, "unproposable_txs", "rbp"),
    (0x2E0F6C6, 0x6171EB, 88, "blocks", "r13"),
    (0x2E0F6E9, 0x4564E0, 112, "certified_hashes", "r12"),
    (0x2E0F70C, 0x6171F1, 136, "rpc_requests", "rax"),
)


def callers(r, require):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    for f in (STEP, GATHER, WRITER, SORT, GATE, 0x2E1B6B0):
        data = r.body(f)
        frame = {i.address: i for i in md.disasm(data, f)}
        require(sum(i.size for i in frame.values()) == len(data), f"incomplete frame {f:#x}")
        ins.update(frame)

    def expect(at, *lines):
        for line in lines:
            op = ins[at]
            require(f"{op.mnemonic} {op.op_str}" == line, f"operand {at:#x}")
            at += op.size
        return at

    def slot(at, addr, target):
        op = ins[at]
        require(op.bytes[:2] == b"\xff\x15" and r.destination(op.bytes, at, 2) == addr and
                r.dyn[addr] == target, f"indirect call {at:#x}")

    # Two independent 60 s timers copied with the mempool. Check the
    # first one here and the order relative to the request sweep.
    expect(0x2E1C56F, "movabs rax, 0x404e000000000000", "mov qword ptr [rsp + 0x948], rax",
           "mov dword ptr [rsp + 0x950], 0", "mov qword ptr [rsp + 0x960], rax",
           "mov dword ptr [rsp + 0x968], 0")
    expect(0x2E1CC34, "lea rdi, [rsp + 0xdd8]", "lea rsi, [rsp + 0x670]", "mov edx, 0x308")
    expect(0x2E1CF58, "lea rsi, [rsp + 0xd20]", "mov edx, 0xbd8", "mov rdi, rbx")
    base = ins[0x2E1CC34].disp - ins[0x2E1CF58].disp
    timer = ins[0x2E1C579].disp - ins[0x2E1CC3C].disp
    require(base == 0xB8 and 0 <= timer < ins[0x2E1CC44].operands[1].imm and
            base+timer == 0x390, "timer offset")
    expect(0x2E0F4B3, "lea rdi, [rax + 0x390]", "lea rsi, [rsp + 0x400]")
    slot(0x2E0F4C2, 0x64E0008, GATE)
    expect(0x2E0F4C8, "test al, al", "mov r13, r14", "je 0x2e0f94e")
    expect(0x2E0F969, "lea rdi, [rax + 0x3a8]")
    slot(0x2E0F986, 0x64E0008, GATE)
    expect(0x154CE54, "mov ebp, dword ptr [rdi + 8]", "test ebp, ebp", "je 0x154cfbe")
    expect(0x154CF9B, "cmp dword ptr [r15], r13d", "setl dl", "jne 0x154cfba")

    expect(0x2E0F4D7, "mov rbx, qword ptr [r9 + 0x298]", "mov rcx, qword ptr [r9 + 0x280]",
           "movabs rax, 0x8000000000000000", "cmp rcx, rax", "jne 0x2e0f518")
    expect(0x2E0F559, "imul rsi, rdx, 0x78", "add rsi, rax", "imul rcx, rcx, 0x78",
           "add rcx, rax", "imul rdx, rdi, 0x78", "add rdx, rax", "mov r8d, 2")
    expect(0x2E0F574, "mov r10, qword ptr [r9 + 0x2f8]", "mov qword ptr [rsp + 0x40], r10",
           "mov rbp, qword ptr [r9 + 0x2b8]", "mov r13, qword ptr [r9 + 0x2d8]",
           "mov r15, qword ptr [r9 + 0xf0]", "mov r12, qword ptr [r9 + 0x190]")
    expect(0x2E0F5E8, "lea rdi, [rsp + 0x460]", "lea rsi, [rsp + 0x4b0]", "call 0x2346b80",
           "mov rdi, qword ptr [rsp + 0x468]", "mov rsi, qword ptr [rsp + 0x470]")
    expect(0x2346B94, "cmp dword ptr [rsi], 2", "jne 0x2346bf5")
    expect(0x2346BC8, "lea rcx, [r15 + 0x78]", "mov qword ptr [rax], rcx", "lea rbx, [r15 + 0x20]")
    expect(0x2346BF8, "call 0x238f540", "mov r15, rax", "mov rbx, rdx")
    expect(0x2346CA3, "mov qword ptr [rax], r15", "mov qword ptr [rax + 8], rbx")
    expect(0x2346D53, "lea rax, [rbp + 0x78]", "mov qword ptr [rsp + 0x28], rax",
           "lea rbx, [rbp + 0x20]")
    expect(0x2346D73, "call 0x238f540")
    expect(0x2E0F61A, "cmp rsi, 2", "jae 0x2e1066e")
    expect(0x2E1066E, "cmp rsi, 0x15", "jae 0x2e107e4", "lea rcx, [rsp + 0x50]",
           "mov edx, 1", "call 0x26d4280", "jmp 0x2e0f624")
    slot(0x2E107E9, 0x64E8778, 0x4F440E0)
    expect(0x2E107EF, "jmp 0x2e0f624")
    expect(0x26D42C8, "mov r8, qword ptr [rax - 8]", "mov rcx, qword ptr [rax + 8]",
           "mov r9d, dword ptr [rcx]", "cmp r9d, dword ptr [r8]", "setl r9b",
           "jne 0x26d4300", "mov r9d, dword ptr [rcx + 4]", "cmp r9d, dword ptr [r8 + 4]",
           "setb r9b", "jne 0x26d4300", "mov r9d, dword ptr [rcx + 8]",
           "cmp r9d, dword ptr [r8 + 8]", "jae 0x26d42b7")

    # The short path omits the sort. Both sort paths rejoin before the
    # descriptor is moved to the final slot of the borrowed tuple.
    start, stop = 0x2E0F632, 0x2E0F986
    send = 0x2E0F8E8
    path = flow.path(ins, start, send) + flow.path(ins, send, stop)[1:]
    pcs = {i.address for i in path}
    expect(0x2E0F632, "mov rax, qword ptr [rsp + 0x470]", "mov qword ptr [rsp + 0x100], rax",
           "movdqu xmm0, xmmword ptr [rsp + 0x460]", "movdqu xmmword ptr [rsp + 0xf0], xmm0")
    for pc, label, off, text, register in LABELS:
        i = ins[pc]
        require(pc in pcs and i.mnemonic == "lea" and i.op_str.startswith("rax, [rip") and
                r.destination(i.bytes, pc, i.size-4) == label and r.read(label, len(text)) == text.encode(),
                "size label")
        pos = off+0x50
        width = str(len(text)) if len(text) < 10 else hex(len(text))
        end = expect(pc+i.size, f"mov qword ptr [rsp + {pos:#x}], rax",
                     f"mov qword ptr [rsp + {pos+8:#x}], {width}")
        if register is not None:
            if register == "rax":
                end = expect(end, "mov rax, qword ptr [rsp + 0x40]")
            expect(end, f"mov qword ptr [rsp + {pos+16:#x}], {register}")
    slot(0x2E0F73C, 0x64E0990, 0x1629690)
    expect(0x2E0F76E, "lea rdx, [rsp + 0x50]", "mov qword ptr [rsp + 0x1e0], rdx")
    slot(0x2E0F79D, 0x64E0F80, 0x1546570)
    expect(0x2E0F8DD, "lea rdx, [rsp + 0x1d0]", "mov rdi, r15", "call 0x25f51f0")
    expect(0x25F52B8, "mov rbp, qword ptr [rbx + 0x10]")
    expect(0x25F594C, "mov r14, qword ptr [rbp + 0xa8]", "mov rbp, qword ptr [rbp + 0xb0]")
    expect(0x2E0F93A, "mov rdi, qword ptr [rsp + 0xf8]", "shl rsi, 4")
    require({0x2E0F73C, 0x2E0F79D, 0x2E0F8E8, stop} <= pcs, "report before sweep")
    print("size record before request sweep", len(path), "instructions")
    return [dict(sender=STEP, gather=GATHER, writer=WRITER, labels=[x[3] for x in LABELS],
                 start=start, end=stop, instructions=len(path),
                 sha256=sha256(b"".join(i.bytes for i in path)).hexdigest())]
