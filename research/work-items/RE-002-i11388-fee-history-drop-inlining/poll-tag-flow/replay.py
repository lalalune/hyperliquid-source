"""MIT. Normal predecessor closure for the two #115 poll drop sites."""
import contextlib
import io
import runpy
import struct
from collections import defaultdict
from pathlib import Path

from capstone import CS_GRP_JUMP, CS_OP_IMM

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    prior = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(*log.getvalue().splitlines()[:3], sep="\n")
poll = prior["poll"]
check, show, reject = (prior[k] for k in ("check", "show", "reject"))
ranges = [(0x2a1fef5, 0x2a1ff06), (0x2a200b4, 0x2a200c1), (0x2a210fb, 0x2a2113d)]
tables = [(0x2a1fd3f, 0x2a1fd46, 0x2a1fd59, 0x601410),
          (0x2a1fdea, 0x2a1fdf6, 0x2a1fe04, 0x601420),
          (0x2a20009, 0x2a2001d, 0x2a2002b, 0x601430)]
pred = defaultdict(set)
indirect = set()
for a, i in poll.items():
    if i.group(CS_GRP_JUMP):
        op = i.operands[0]
        if op.type == CS_OP_IMM:
            assert op.imm in poll
            pred[op.imm].add(a)
        else:
            indirect.add(a)
    if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
        pred[a+i.size].add(a)
assert indirect == {row[2] for row in tables}
pads = {row[2] for row in prior["outer"] if row[2]}
print("LSDA pads", *map(hex, sorted(pads)))
direct = {a: set(v) for a, v in pred.items()}
for start, lea, end, base in tables:
    show(poll, start, end+2)
    last = start
    for a in poll:
        if start < a <= end:
            assert direct[a] == {last} and a not in pads
            last = a
    assert poll[start].mnemonic == "movzx" and poll[start].op_str.startswith("eax, byte ptr")
    assert lea+7+poll[lea].disp == base
    check(poll, lea+7, "movsxd rax, dword ptr [rcx + rax*4]")
    check(poll, lea+11, "add rax, rcx")
    check(poll, end, "jmp rax")
    # Overapproximate byte index, including adjacent data beyond actual tables.
    raw = prior["read"](base, 1024)
    dest = [base+d for d in struct.unpack("<256i", raw)]
    print(hex(base), raw[:16].hex(), "first four", *map(hex, dest[:4]))
    for v in dest:
        if v in poll:
            pred[v].add(end)


def single_chain(start, stop, edges):
    previous = start
    for a in poll:
        if start < a < stop:
            assert edges[a] == {previous} and a not in pads, (hex(a), edges[a])
            previous = a


for lo, hi in ranges:
    show(poll, lo, hi)
    single_chain(lo, hi, pred)
    print("entry", hex(lo), *map(hex, sorted(pred[lo])))
assert pred[0x2a200b4] == {0x2a1ff00} and 0x2a200b4 not in pads
single_chain(0x2a1fef2, 0x2a1ff06, pred)
assert pred[0x2a1fef2] == {0x2a1fea4, 0x2a1feef}
assert pred[0x2a210d0] == {0x2a20f2a, 0x2a20f74, 0x2a20ff2}
single_chain(0x2a210d0, 0x2a2113d, pred)
show(poll, 0x2a1fea1, 0x2a1fef5)
show(poll, 0x2a210d0, 0x2a210fb)
for a in sorted(pred[0x2a210d0]):
    show(poll, a, a+1)
check(poll, 0x2a2110b, "test rsi, rsi")
check(poll, 0x2a2110e, "je 0x2a21149")
check(poll, 0x2a21110, "shl rsi, 5")
check(poll, 0x2a21114, "mov rdi, qword ptr [rsp + 0x10]")
check(poll, 0x2a21119, "xor edx, edx")
i = poll[0x2a2111b]
assert i.mnemonic == "call" and i.address+i.size+i.disp == 0x64df4a0
check(poll, 0x2a21129, "mov r13, qword ptr [rsp + 8]")
assert prior["targets"][9] == 0x29ef352
print("first site tag 9 -> ret; second site needs post-call tag != 37")
for dst in (0x2a1ff00, 0x2a200bc, 0x2a21121, 0x2a21130):
    lo, hi = next(r for r in ranges if r[0] < dst < r[1])
    reject("bypass "+hex(dst), single_chain, lo, hi, {**pred, dst: pred[dst] | {0x2a1fd59}})
for addr, byte in [(0x2a1fef5, 3), (0x2a210fb, 3), (0x2a2112e, 0x75)]:
    i = poll[addr]
    buf = i.bytes.copy()
    buf[0 if byte == 0x75 else -1] = byte
    changed, = prior["decoder"].disasm(bytes(buf), addr)
    reject(hex(addr), check, {addr: changed}, addr, i.mnemonic+" "+i.op_str)
