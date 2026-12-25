"""Evaluate the decoded #115 failure switch. No target instructions execute."""
import itertools
import struct
import subprocess
import sys
from pathlib import Path
import capstone as cs

binary, work = map(Path, sys.argv[1:])
data = binary.read_bytes()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
print("capstone", cs.__version__)
ins = {}
for start, end in [(0x5cf5100, 0x5cf55d7), (0x2b3c9d0, 0x2b3ccb6)]:
    for i in decoder.disasm(data[start-4096:end-4096], start):
        ins[i.address] = i

def imm(addr):
    return ins[addr].operands[-1].imm

def ref(addr):
    i = ins[addr]
    return addr + i.size + i.operands[-1].mem.disp

base = ref(0x5cf540c)
table = [base + x for x in struct.unpack_from("<4i", data, base)]
print("switch", hex(base), list(map(hex, table)))
assert ref(0x2b3cb6a) == 0x64e7718 and imm(0x5cf5359) == 0x5cf5407
assert imm(0x5cf5160) == 1 and ins[0x5cf5156].op_str == "edx, edx"
assert ins[0x5cf5233].op_str == "r14d, r14d"
assert ins[0x5cf516c].op_str == "rax, r14"
assert ref(0x2b3cbf6) == 0x431a60
assert data[0x431a60:0x431a81] == b"\x1eOS can't spawn worker thread: \xc0\0"

# The two sinks represent tag 1 with RDX retained and tag 0 with
# unspecified RDX. Record the argument of the drop call before that sink.
def oracle(case):
    read = dropped = 0
    if len(case) == 3:
        word, workers, kind = case
        pc = table[word & imm(0x5cf5409)]
        high = word >> 32
        if ins[pc].mnemonic == "movzx":
            read = word + ins[pc].operands[-1].mem.disp
            value = kind
        elif pc == 0x5cf5434:
            value = min(word >> imm(0x5cf5437), imm(0x5cf543e))
        else:
            assert pc == 0x5cf5422
            value = None
        if value is None:
            dest = imm(0x5cf5432) if high == imm(0x5cf5429) else imm(0x5cf542c)
        else:
            dest = 0x5cf5454 if value & 255 == imm(0x5cf544c) else imm(0x5cf544e)
        if dest == 0x5cf5454:
            assert ins[dest].operands[-1].mem.disp == 248
            if workers:
                assert imm(0x5cf5467) == 0x5cf33b0
                dropped = word
                dest = imm(0x5cf546c)
            else:
                dest = imm(0x5cf545e)
        tag = {0x5cf5158: 1, 0x5cf5233: 0}[dest]
    else:
        tag, word = case
    assert ins[0x2b3cb73].mnemonic == "setne" and ins[0x2b3cb76].op_str == "cl, al"
    assert imm(0x2b3cb7b) == 0x2b3cbd5
    panic = (int(word != 0) & tag) == imm(0x2b3cb78)
    return read, dropped, word if panic else 0

cases = list(itertools.product(range(256), [0, 1, 2**64-1]))
for t, k, n in itertools.product(range(4), [0,10,11,12,13,14,41,42,43,267,269,2**32-1], [0,1,2**64-1]):
    cases.append(((4096 if t < 2 else k << 32) | t, n, k & 255))
def lines(rows):
    return "".join(" ".join(map(str, row)) + "\n" for row in rows)
inputs = lines(cases)
expected = lines(map(oracle, cases))
for profile in ["dev", "opt"]:
    actual = subprocess.check_output([work/profile], input=inputs, text=True)
    assert actual == expected
    print(profile, len(cases), "matched", len(set(actual.splitlines())), "distinct outputs")
for case in cases[768:]:
    print(*case, "=>", *oracle(case))
for addr in (0x5cf5429, 0x5cf544c, 0x5cf541c, 0x2b3cb78, base):
    if addr == base:
        table.reverse()
    else:
        old = ins[addr]
        raw = bytearray(old.bytes)
        raw[-1] ^= 1
        ins[addr] = next(decoder.disasm(bytes(raw), addr))
    diff = sum(a != b for a,b in zip(expected.splitlines(), lines(map(oracle, cases)).splitlines()))
    assert diff
    print("mutation", hex(addr), diff, "differences")
    if addr == base:
        table.reverse()
    else:
        ins[addr] = old
