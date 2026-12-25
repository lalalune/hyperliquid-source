"""MIT. Static propagation of tag 9 output through the nested calls."""
import contextlib
import io
from pathlib import Path
import runpy
from capstone import CS_OP_REG, CS_OP_IMM, CS_OP_MEM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as trace:
    edge = runpy.run_path(str(here.parent / "tip-overflow-exit/replay.py"))
    base = runpy.run_path(str(here.parent / "poll-owner-transfer/replay.py"))
for line in trace.getvalue().splitlines():
    if line.startswith(("RE-002", "FDE", "RELATIVE", "0x47e2fc", "0x941b08", "matched")):
        print(line)
p = base["p"]
body = {**edge["poll"], **edge["convert"], **edge["code"]}
for lo, hi in [(0x2a20872, 0x2a20965), (0x1705060, 0x17050dc), (0x170514f, 0x170515e),
               (0x5bdbf30, 0x5bdbfcc), (0x5bdc8ce, 0x5bdc917), (0x2a20a60, 0x2a20af3)]:
    p["show"](body, lo, hi)
for a, expected in [(0x2a2092b, "lea rdi, [rsp + 0x208]"), (0x2a20933, "lea rsi, [rsp + 0xb0]"),
                    (0x170507f, "mov r14, rdi"), (0x17050cc, "mov rdi, r14"),
                    (0x5bdbf44, "mov r14, rdi"), (0x5bdbfa2, "test al, al"),
                    (0x5bdbfa4, "jne 0x5bdcc90"), (0x5bdbfc7, "jmp 0x5bdc8ce"),
                    (0x5bdc8f4, "bt rcx, rax"), (0x5bdc8f8, "jb 0x5bdc902"),
                    (0x5bdc8fd, "call 0x5bdd8a0"), (0x17050d5, "cmp byte ptr [rbx], 0x24"),
                    (0x17050d8, "ja 0x1705147"), (0x2a2095f, "jne 0x2a20a60")]:
    p["check"](body, a, expected)
assert not body[0x5bdc8ea].operands[1].imm & (1 << 9)


def project(ins, seed):
    # Relative addresses in disjoint constructor stack, poll stack and result.
    mem = bytearray(2048)
    mem[1024:1152] = bytes(seed ^ i for i in range(128))
    mem[32:56] = bytes((seed + 160 + i) % 256 for i in range(24))
    mem[512+472:512+480] = (1536).to_bytes(8, "little")
    reg = {"r14": 1032, "rsp": 0}
    written = set()

    def moves(pc, end):
        while pc < end:
            i = ins[pc]
            assert i.mnemonic in ("mov", "movabs", "movups", "movupd")
            dst, src = i.operands

            def address(o):
                assert o.type == CS_OP_MEM and not o.mem.index
                return reg[i.reg_name(o.mem.base)] + o.mem.disp

            if src.type == CS_OP_REG:
                value = reg[i.reg_name(src.reg)]
            elif src.type == CS_OP_IMM:
                value = src.imm % (1 << (dst.size*8))
            else:
                at = address(src)
                value = int.from_bytes(mem[at:at+src.size], "little")
            if dst.type == CS_OP_REG:
                reg[i.reg_name(dst.reg)] = value
            else:
                at = address(dst)
                written.update(range(at, at+dst.size))
                mem[at:at+dst.size] = value.to_bytes(dst.size, "little")
            pc += i.size
        assert pc == end

    moves(0x5bdbfaa, 0x5bdbfc7)
    moves(0x5bdc8ce, 0x5bdc8e1)
    reg = {"rsp": 512, "rbx": ins[0x2a20872].operands[1].imm % (1 << 64)}
    moves(0x2a20941, 0x2a20949)
    moves(0x2a20a60, 0x2a20af3)
    return mem[1536:1664].hex(), written


rows = base["build"](here / "result.rs")
assert len(rows) == 256
for seed, row in enumerate(rows):
    actual, touched = project(body, seed)
    assert actual == row
    assert touched == set(range(1024, 1048)) | set(range(1056, 1088)) | set(range(1536, 1664))
    if seed in (0, 255):
        print(seed, actual)
print("matched", len(rows), "x 128, staged 56 written / 72 retained")
for a, j, v in [(0x5bdbfbd, 2, 6), (0x5bdbfbd, 6, 0xa5), (0x5bdbfaf, -1, 0x20),
                (0x5bdc8d2, -4, 3), (0x2a20ae0, -1, 0x20)]:
    buf = body[a].bytes.copy()
    buf[j] = v
    changed, = p["decoder"].disasm(bytes(buf), a)
    assert changed.size == body[a].size
    assert project({**body, a: changed}, 0)[0] != rows[0]
    print("rejected", hex(a), buf.hex(), changed.mnemonic, changed.op_str)
