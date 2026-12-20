"""Bind the log vectors to the #115 commit walk, including their field order."""
from hashlib import sha256
import importlib.util
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "listener_paths", HERE.parent / "RE-012-i3911-gossip-flag-writers/flow.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

WALK = 0x2E157C0
# UTC, rollover, tuple stack base, call, writer and label transfers.
SITES = (
    (0x2E16D9F, 0x2E16E78, 0x1A0, 0x2E17147, 0x25F31E0,
     [(0x2E16DC9, 0x61717A, 40, "committed"),
      (0x2E16DE4, 0x617183, 56, "block hashes"),
      (0x2E16DFF, 0x61718F, 72, "tx hashes")]),
    (0x2E171B6, 0x2E1722E, 0x440, 0x2E1736B, 0x25F3940,
     [(0x2E171DA, 0x617198, 16, "committed block sizes")]),
    (0x2E18862, 0x2E188E4, 0x440, 0x2E18A32, 0x25F0AE0,
     [(0x2E18874, 0x6172AE, 16, "dropping txs")]),
    (0x2E18C12, 0x2E18C94, 0x440, 0x2E18E03, 0x25F2170,
     [(0x2E18C24, 0x6171BB, 16, "dropping blocks")]),
)


def callers(r, require):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    data = r.body(WALK)
    ins = {op.address: op for op in md.disasm(data, WALK)}
    require(sum(i.size for i in ins.values()) == len(data) == 16437, "commit frame")

    def expect(at, *lines):
        for line in lines:
            op = ins[at]
            require(op.mnemonic + " " + op.op_str == line, f"commit operand {at:#x}")
            at += op.size

    rows = []
    for clock, rollover, base, call, target, labels in SITES:
        path = flow.path(ins, clock, call)
        ops = {op.address: op for op in path}
        for pc, slot in ((clock, 0x64E0990), (rollover, 0x64E0F80)):
            i = ops[pc]
            require(i.bytes[:2] == b"\xff\x15" and r.destination(i.bytes, pc, 2) == slot,
                    "clock slot")
        for pc, addr, off, text in labels:
            i = ops[pc]
            require(clock < pc < rollover and i.mnemonic == "lea" and "[rip" in i.op_str and
                    r.destination(i.bytes, pc, i.size-4) == addr and
                    r.read(addr, len(text)) == text.encode(), "label")
            expect(pc+i.size, f"mov qword ptr [rsp + {base+off:#x}], {i.op_str.split(',')[0]}",
                   f"mov qword ptr [rsp + {base+off+8:#x}], {len(text):#x}" if len(text) >= 10 else
                   f"mov qword ptr [rsp + {base+off+8:#x}], {len(text)}")
        require(path[-3].mnemonic == "lea" and path[-3].op_str == f"rdx, [rsp + {base:#x}]" and
                path[-1].bytes[0] == 0xE8 and r.destination(path[-1].bytes, call, 1) == target,
                "record and destination")
        print("commit path", hex(clock), hex(call), hex(target), labels[0][3], len(path))
        rows.append(dict(utc=clock, rollover=rollover, base=base, call=call, writer=target,
                         labels=[dict(load=pc, address=addr, offset=off, text=text)
                                 for pc, addr, off, text in labels],
                         steps=len(path), path_sha256=sha256(b"".join(i.bytes for i in path)).hexdigest()))

    # The two u64 accumulators saturate independently before the size pair is stored.
    expect(0x2E15FC4, "call 0x2e1f740", "test rax, rax", "je 0x2e16f57",
           "mov r14, qword ptr [rax + 0x38]", "mov rcx, r13",
           "add rcx, qword ptr [r14 + 0x20]", "mov r13, rcx", "mov rdx, 0xffffffffffffffff",
           "cmovb r13, rdx", "cmovae r13, rcx", "mov rcx, qword ptr [rsp + 0x10]",
           "add rcx, qword ptr [rax + 0x40]", "mov rax, rcx", "cmovb rax, rdx", "cmovae rax, rcx")
    expect(0x2E1600D, "mov qword ptr [rsp + 0x10], rax")
    # Preserve transaction order within each block, then append its identity
    # and the 48-byte (key, n_bytes, weight) tuple before loading the parent.
    expect(0x2E16280, "mov rax, qword ptr [rsp + 0x188]", "add rax, rbx")
    expect(0x2E162A4, "movdqu xmmword ptr [r15 + rax], xmm0", "inc r14",
           "mov qword ptr [rsp + 0x190], r14", "add r15, 0x20")
    expect(0x2E1631C, "mov rax, qword ptr [rsp + 0x340]", "mov rcx, rbx", "shl rcx, 5")
    expect(0x2E16343, "movdqu xmmword ptr [rax + rcx], xmm0", "inc rbx",
           "mov qword ptr [rsp + 0x348], rbx")
    expect(0x2E16373, "mov rax, qword ptr [rsp + 0x380]", "lea rcx, [r14 + r14*2]", "shl rcx, 4",
           "movaps xmm0, xmmword ptr [rsp + 0x3c0]", "movaps xmm1, xmmword ptr [rsp + 0x3d0]",
           "movups xmmword ptr [rax + rcx + 0x10], xmm1", "movups xmmword ptr [rax + rcx], xmm0",
           "mov qword ptr [rax + rcx + 0x20], r13", "mov rdx, qword ptr [rsp + 0x10]",
           "mov qword ptr [rax + rcx + 0x28], rdx")
    expect(0x2E163E8, "movups xmm0, xmmword ptr [rcx + 0x48]", "movups xmm1, xmmword ptr [rcx + 0x58]",
           "movaps xmmword ptr [rsp + 0x3d0], xmm1", "movaps xmmword ptr [rsp + 0x3c0], xmm0")
    expect(0x2E16D7F, "mov r13, qword ptr [rsp + 0x338]", "mov rbx, qword ptr [rsp + 0x340]",
           "mov r14, qword ptr [rsp + 0x348]")
    expect(0x2E16DB1, "mov qword ptr [rsp + 0x1b0], r13", "mov qword ptr [rsp + 0x1b8], rbx",
           "mov qword ptr [rsp + 0x1c0], r14")
    expect(0x2E16E1A, "lea rax, [rsp + 0x180]", "mov qword ptr [rsp + 0x1f8], rax")
    expect(0x2E171F5, "lea rdx, [rsp + 0x378]", "mov qword ptr [rsp + 0x460], rdx")
    expect(0x2E18839, "mov r12, qword ptr [rsp + 0xc0]", "test r12, r12", "je 0x2e1892b")
    expect(0x2E1889F, "mov qword ptr [rsp + 0x470], r12")
    expect(0x2E18BE9, "mov rbx, qword ptr [rsp + 0xe0]", "test rbx, rbx", "je 0x2e18cdb")
    expect(0x2E18C4F, "mov qword ptr [rsp + 0x470], rbx")
    return rows
