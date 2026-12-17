"""Compare caller packing, both release paths and distributor entry. MIT."""
from pathlib import Path
import itertools
import struct
import sys

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parent / "fill-clone"))
from check_clone import start, compare, x, m, mem, r, ins, v, decode, edge
from check import exception_table

rows = exception_table(0x3c10000)
assert [row for row in rows if row[0] <= 0x3c10bc9 < row[1]] == [
    (0x3c10baf, 0x3c10bce, 0x3c11264, 0)]
assert v.fde(0x3c1ae50) == (0x3c1ae50, 0x3c1b378)
for a, b in [(0x3c10637,0x3c10645), (0x3c10aa0,0x3c10bed),
             (0x3c11264,0x3c1128e), (0x3c1b121,0x3c1b162)]:
    ins.update(decode(a, b))
for pc in (0x3c10be7,0x3c11280):
    edge(ins[pc], 0x64df4a0, 0x635de30)
assert ins[0x3c10bc9].op_str == "0x3c1ae50"


def until(pc, *ends):
    for _ in range(80):
        if pc in ends:
            return pc
        assert pc in ins and ins[pc].mnemonic != "call"
        pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("unexpected path")


def oracle(side, dst):
    mem.put_bytes(x.HEAP_BASE, side)
    r[x.R15] = x.HEAP_BASE
    if until(0x3c10637, 0x3c10645, 0x3c10bed) == 0x3c10bed:
        return "skip"
    events = start(side, r[x.R13], dst)
    if isinstance(events, str):
        return events
    until(0x3c10aa0, 0x3c10bc9)
    arg = r[x.RCX]
    out = "".join(events) + "{} {} {} ".format(*struct.unpack("<3Q", mem.bytes_at(arg+96,24)))
    if mem.read(arg,8) == 1:
        out += f"P{mem.read(arg+8,8)}," + mem.bytes_at(arg+16,20).hex()
    saved = r[:]
    r[x.R15] = arg
    if until(0x3c1b121, 0x3c1b162, 0x3c1b31a) == 0x3c1b162:
        out += f"S{r[x.RDX]},{r[x.RBX]},{r[x.RCX]}," + mem.bytes_at(r[x.R8],20).hex()
    # Destroy stack argument header to distinguish register-based cleanup.
    mem.put_bytes(arg, bytes(120))
    frees = []
    for entry, call, end in [(0x3c10bce,0x3c10be7,0x3c10bed),
                             (0x3c11264,0x3c11280,0x3c11286)]:
        r[:] = saved
        if until(entry, call, end) == call:
            assert r[x.RDX] == 0
            frees.append(f"F{r[x.RDI]},{r[x.RSI]}")
        else:
            frees.append("")
    assert frees[0] == frees[1]
    return out + frees[0]


high = 1 << 63
cases = []
for kind, tag, n, amount, dst in itertools.product(
        (0,1,2,3,high+2), (0,high,high+1), (0,1,7,2**58-1,2**58),
        (0,1,100,2**64//100+1,2**64-1), (0,4096,2**64-16)):
    side = bytearray((i*17+amount)%256 for i in range(176))
    for off, value in [(56,kind),(96,tag),(112,n),(120,amount)]:
        struct.pack_into("<Q",side,off,value)
    cases.append(((*struct.unpack("<22Q",side),dst),oracle(side,dst)))
compare(q, cases, "let remaining = side_word(side, 0x78);",
        "let remaining = side_word(side, 0x78).wrapping_mul(100);")
