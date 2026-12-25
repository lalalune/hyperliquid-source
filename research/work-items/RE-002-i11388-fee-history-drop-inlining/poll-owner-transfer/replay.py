"""MIT. RE-002 #11388. Symbolic byte origins, static ELF only."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from capstone import CS_AC_WRITE, CS_OP_MEM, CS_OP_REG, CS_OP_IMM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    cfg = runpy.run_path(str(here.parent / "poll-tag-flow/replay.py"))
print(*log.getvalue().splitlines()[:2], sep="\n")
p, code = cfg["prior"], cfg["poll"]
show, check = p["show"], p["check"]
show(code, 0x2a1fd20, 0x2a1fe68)
show(code, 0x2a21beb, 0x2a21c2e)
check(code, 0x2a1fd34, "mov r13, rsi")
check(code, 0x2a1fd3f, "movzx eax, byte ptr [rsi + 0x2f0]")
check(code, 0x2a1fdea, "movzx eax, byte ptr [r13 + 0x2e8]")
check(code, 0x2a1fdd9, "jmp 0x2a1fe1d")
check(code, 0x2a1fdf2, "lea rbx, [r13 + 0x48]")
for base, expected in [(0x601410, (0x2a1fd5b, 0x2a1fddb)), (0x601420, (0x2a1fe06, 0x2a20002))]:
    data = p["read"](base, 16)
    targets = [base + n for n in struct.unpack("<4i", data)]
    print(hex(base), data.hex(), *map(hex, targets))
    assert (targets[0], targets[3]) == expected

slots = [*range(0x1d0, 0x1d8), *range(0x1f0, 0x1f8)]
refs = []
for a, i in code.items():
    for o in i.operands:
        if o.type == CS_OP_MEM and i.reg_name(o.mem.base) == "rsp":
            assert not o.mem.index
            if set(slots).intersection(range(o.mem.disp, o.mem.disp + o.size)):
                refs.append((hex(a), bool(o.access & CS_AC_WRITE)))
print("direct rsp refs (VA, write)", refs)
assert refs == [('0x2a1fd7d', True), ('0x2a1fd89', True), ('0x2a21bf5', False),
                ('0x2a21c0a', False), ('0x2a21c16', False)]


def origins(body, fresh):
    frame = list(range(256, 256+755))
    stack = [None]*728
    regs = {}
    pc = 0x2a1fd5b if fresh else 0x2a1fe06
    while pc != 0x2a1fe68:
        i = body[pc]
        pc += i.size
        if i.mnemonic == "jmp":
            pc = i.operands[0].imm
            continue
        dst, src = i.operands

        def memory(o):
            assert not o.mem.index
            return {"r13": frame, "rsp": stack}[i.reg_name(o.mem.base)]

        if i.mnemonic == "lea":
            assert i.op_str in ("rbx, [r13 + 0x48]", "rdx, [r13 + 0x2e8]")
            value = [i.op_str]*8
        else:
            assert i.mnemonic in ("mov", "movups", "movupd")
            if src.type == CS_OP_IMM:
                value = list(src.imm.to_bytes(dst.size, "little"))
            elif src.type == CS_OP_REG:
                value = regs[src.reg]
            else:
                value = memory(src)[src.mem.disp:src.mem.disp+src.size]
        assert len(value) == dst.size
        if dst.type == CS_OP_REG:
            regs[dst.reg] = value
        else:
            memory(dst)[dst.mem.disp:dst.mem.disp+dst.size] = value
    saved = [stack[j] for j in slots]
    return frame, [] if saved == [None]*16 else saved


def build(source):
    args = ["rustc", "+1.95.0"]
    print(subprocess.check_output(args + ["--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        binary = tmp + "/model"
        outputs = []
        for _ in range(2):
            subprocess.run(args + ["--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "lto=thin",
                                   str(source), "-o", binary], check=True)
            outputs.append(subprocess.check_output([binary], text=True))
        assert outputs[0] == outputs[1]
        return outputs[0].splitlines()


def mutate(a, index, byte):
    buf = code[a].bytes.copy()
    buf[index] = byte
    changed, = p["decoder"].disasm(bytes(buf), a)
    assert changed.size == code[a].size
    return {**code, a: changed}


if __name__ == "__main__":
    rows = list(map(json.loads, build(here / "owner.rs")))
    assert len(rows) == 4
    for fresh, at in [(True, 0), (False, 2)]:
        expected = tuple(rows[at:at+2])
        assert origins(code, fresh) == expected
        frame, saved = expected
        print("fresh", fresh, "matched", len(frame), "frame origins, saved", saved)
        print("active triple", frame[168:192], "flags", frame[744:])
        for a, idx, byte in [(0x2a1fe54, -4, 0xa0), (0x2a1fe28, -1, 0)] + (
                [(0x2a1fd85, -1, 0x20), (0x2a1fd6f, -1, 1)] if fresh else []):
            assert origins(mutate(a, idx, byte), fresh) != expected
            print("rejected", hex(a), idx, byte)
