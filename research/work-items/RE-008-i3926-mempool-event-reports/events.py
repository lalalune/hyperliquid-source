"""Trace each label-bearing record to a complete writer, through an active liner path."""
from functools import lru_cache
import importlib.util
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "listener_path", HERE.parent / "RE-012-i3911-gossip-flag-writers/flow.py")
flow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(flow)

ADMIT, PEERS, BLOCK = 0x2E1A120, 0x2E098E0, 0x2E1DA10
LOCAL, REMOTE, EVICT, REG, MISSING = 0x25F1340, 0x25F2B70, 0x25EF860, 0x25F69F0, 0x25F2530
RESULT, ERROR = 0x2E21840, 0x25FBB90
# Producer, UTC load, label and optional status, record base, call, writer.
RPC = b"add_rpc_tx"
SITES = (
    (ADMIT, 0x2E1A4CD, 0x2E1A4F2, 0x6172E3, b"add_tx", (0x2E1A54A, 0x6172E9, b"ok", 88),
     0x1B0, 0x2E1A6A0, LOCAL),
    (PEERS, 0x2E0CEDF, 0x2E0CEFD, 0x617146, RPC, (0x2E0CF4B, 0x617155, b"added", 96),
     0x50, 0x2E0D0A8, REMOTE),
    (PEERS, 0x2E0D3B8, 0x2E0D3D6, 0x617146, RPC, (0x2E0D424, 0x617150, b"known", 96),
     0x50, 0x2E0D5A4, REMOTE),
    (BLOCK, 0x2E1ED82, 0x2E1ED8F, 0x617207, b"evicting displaced block", None,
     0x270, 0x2E1F297, EVICT),
    (BLOCK, 0x2E1DCCA, 0x2E1DCF5, 0x6171AD, b"register_block", None,
     0x440, 0x2E1DE92, REG),
    (BLOCK, 0x2E1E636, 0x2E1E65F, 0x61715D, b"store_block unknown tx hashes", None,
     0x270, 0x2E1E7D9, MISSING),
)


def callers(r, require):
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True

    @lru_cache(maxsize=None)
    def instructions(a):
        body = r.body(a)
        ins = {i.address: i for i in dis.disasm(body, a)}
        require(sum(i.size for i in ins.values()) == len(body), "producer boundary")
        return ins

    def expect(a, points):
        table = instructions(a)
        for pc, value in points.items():
            ins = table[pc]
            require(f"{ins.mnemonic} {ins.op_str}" == value, f"input {pc:#x}")

    def string(ops, pc, addr, literal, offset):
        op = ops[pc]
        require(op.mnemonic == "lea" and "[rip" in op.op_str and
                r.destination(op.bytes, pc, op.size-4) == addr and
                r.read(addr, len(literal)) == literal, "label address")
        store = ops[pc+op.size]
        size = ops[store.address+store.size]
        require(store.mnemonic == size.mnemonic == "mov" and
                store.op_str == f"qword ptr [rsp + {offset:#x}], {op.op_str.split(',')[0]}" and
                size.op_str.startswith(f"qword ptr [rsp + {offset+8:#x}], ") and
                size.operands[1].imm == len(literal), "label transfer")

    def slot(op, expected):
        require(op.bytes[:2] == b"\xff\x15" and
                r.destination(op.bytes, op.address, 2) == expected, "indirect call")

    def call(a, at, dest):
        op = instructions(a)[at]
        require(op.mnemonic == "call" and op.bytes[0] == 0xE8 and
                r.destination(op.bytes, at, 1) == dest, "call operand")

    records = []
    for start, utc, lea, addr, label, status, base, at, dest in SITES:
        path = flow.path(instructions(start), utc, at)
        ops = {i.address: i for i in path}
        slot(ops[utc], 0x64E0990)
        rolled, = [i for i in path if i.bytes[:2] == b"\xff\x15" and
                   r.destination(i.bytes, i.address, 2) == 0x64E0F80]
        require(utc < lea < rolled.address < at, "clock, label, rollover")
        string(ops, lea, addr, label, base+16)
        if status:
            pc, token, text, offset = status
            string(ops, pc, token, text, base+offset)
        require(path[-3].op_str == f"rdx, [rsp + {base:#x}]" or
                path[-2].op_str == f"rdx, [rsp + {base:#x}]", "row argument")
        call(start, at, dest)
        print("event", hex(at), hex(dest), label, status[2] if status else b"", len(path))
        records.append(dict(producer=start, utc=utc, label=addr, lea=lea, text=label.decode(),
                            status=status[2].decode() if status else None, call=at, row=dest,
                            stack=base, rollover=rolled.address, steps=len(path),
                            path_sha256=r.sha(b"".join(bytes(i.bytes) for i in path))))

    # Only the observed success writes this particular four-field row.
    expect(ADMIT, {0x2E1A131: "mov qword ptr [rsp + 0x2e8], rdx",
                   0x2E1A51D: "movups xmmword ptr [rsp + 0x1d0], xmm0",
                   0x2E1A525: "movups xmmword ptr [rsp + 0x1e0], xmm1",
                   0x2E1A52D: "mov rax, qword ptr [rsp + 0x2e8]",
                   0x2E1A538: "movups xmmword ptr [rsp + 0x1f0], xmm0",
                   0x2E1A540: "mov eax, dword ptr [rax + 0x10]",
                   0x2E1A543: "mov dword ptr [rsp + 0x200], eax"})
    for base in (0x2E0CEFD, 0x2E0D3D6):
        expect(PEERS, {base+0x25: "lea rax, [rsp + 0x58]",
                       base+0x2A: "movups xmmword ptr [rax + 0x28], xmm1",
                       base+0x2E: "movups xmmword ptr [rax + 0x18], xmm0",
                       base+0x44: "movdqu xmmword ptr [rax + 0x48], xmm1",
                       base+0x49: "movdqu xmmword ptr [rax + 0x38], xmm0"})
    expect(BLOCK, {
        0x2E1DA79: "mov cl, 3", 0x2E1DA7E: "jb 0x2e1dbfe", 0x2E1DBEE: "mov cl, 4",
        0x2E1DBFE: "mov byte ptr [rsp + 0x278], cl",
        0x2E1DC9A: "mov byte ptr [rsp + 0x270], 1",
        0x2E1EC5A: "mov byte ptr [rsp + 0x278], 0x10",
        0x2E1EC62: "mov byte ptr [rsp + 0x270], 2",
        0x2E1DD2C: "lea rdx, [rsp + 0x270]",
        0x2E1DD34: "mov qword ptr [rsp + 0x480], rdx",
        0x2E1E607: "lea rbx, [rsp + 0x408]",
        0x2E1E61F: "cmp qword ptr [rsp + 0x418], 0",
        0x2E1E628: "je 0x2e1e818", 0x2E1E67A: "mov qword ptr [rsp + 0x290], rbx",
        0x2E1EDAA: "movaps xmm0, xmmword ptr [rsp + 0x420]",
        0x2E1EDB2: "movaps xmm1, xmmword ptr [rsp + 0x430]",
        0x2E1EDBA: "movups xmmword ptr [rsp + 0x290], xmm0",
        0x2E1EDC2: "movups xmmword ptr [rsp + 0x2a0], xmm1",
        0x2E1EDCD: "mov qword ptr [rsp + 0x2b0], r15",
        0x2E1EDDD: "mov qword ptr [rsp + 0x2b8], rbp",
        0x2E1EDE5: "mov qword ptr [rsp + 0x2c0], rbx",
        0x2E1F108: "mov byte ptr [rsp + 0x271], al",
        0x2E1F10F: "movaps xmm0, xmmword ptr [rsp + 0x420]",
        0x2E1F117: "movaps xmm1, xmmword ptr [rsp + 0x430]",
        0x2E1F11F: "movups xmmword ptr [rsp + 0x272], xmm0",
        0x2E1F127: "movups xmmword ptr [rsp + 0x282], xmm1",
        0x2E1F12F: "mov byte ptr [rsp + 0x270], 0",
    })
    slot(instructions(BLOCK)[0x2E1ED53], 0x64E8768)
    require(r.dyn[0x64E8768] == 0x57E8870, "display helper")
    call(REG, REG+0x1EA, RESULT)
    call(RESULT, RESULT+0x13A, 0x26310E0)
    call(RESULT, RESULT+0x1E4, ERROR)
    expect(RESULT, {RESULT+0xF: "movzx eax, byte ptr [rdi]",
                    RESULT+0x16: "cmp eax, 1", RESULT+0xFB: "cmp byte ptr [r14 + 1], 0",
                    RESULT+0x106: "add r14, 2", RESULT+0x1BB: "add r14, 8"})
    for a, widths in ((LOCAL, [(66, 32), (42, 20)]), (REMOTE, [(66, 32)]*2),
                      (EVICT, [(66, 32)]), (REG, [(66, 32)]), (MISSING, [(66, 32)]*2)):
        ops = list(instructions(a).values())
        calls = [j for j, i in enumerate(ops) if i.bytes[:2] == b"\xff\x15" and
                 r.destination(i.bytes, i.address, 2) == 0x64E4D08]
        for index, (size, count) in zip(calls, widths, strict=True):
            window = {i.op_str for i in ops[index-5:index] if i.mnemonic == "mov"}
            require({f"esi, {size:#x}", f"ecx, {count:#x}"} <= window and
                    ops[index-1].op_str == "r8d, r8d" and ops[index-1].mnemonic == "xor",
                    "hex input or trimming mode")
    return records
