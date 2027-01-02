"""Static caller slices, intercepting calls before their bodies. MIT."""
from pathlib import Path
import itertools
import sys

q = Path(__file__).resolve().parent
sys.path[:0] = [str(q.parent / "secondary-entry"), "tools"]
from replay import compare
from check import v, decode, rel, edge
import fees_credit_caller_115 as x

if not (v.fde(0x3c10000) == (0x3c10000, 0x3c1128e)):
    raise AssertionError()
ins = {}
for a, b in [(0x3c1095f, 0x3c10aa0), (0x3c11111, 0x3c11136), (0x3c11256, 0x3c11264)]:
    ins.update(decode(a, b))
for pc, slot in [(0x3c109e1, 0x64df498), (0x3c1125e, 0x64df498), (0x3c10a0f, 0x64df480)]:
    edge(ins[pc], slot, rel[slot][0])
if not (0x3c10a61 + ins[0x3c10a5b].disp == 0x64df508):
    raise AssertionError()

m = x.Machine(x.Image(v.b))
r = m.regs
mem = m.memory


def start(side, kind, dst):
    r[:] = [x.POISON]*16
    mem.reset(256)
    r[x.R15] = x.HEAP_BASE
    r[x.R13] = kind
    r[x.RSP] = x.STACK_TOP - 1024
    mem.put_bytes(x.HEAP_BASE, side)
    pc = 0x3c1095f
    events = []
    for _ in range(130):
        if pc == 0x3c10aa0:
            return events
        i = ins[pc]
        if i.mnemonic == "call":
            a, b, c = r[x.RDI], r[x.RSI], r[x.RDX]
            if pc in (0x3c109e1, 0x3c1125e):
                return "".join(events) + f"E{a},{b}"
            if pc == 0x3c10a0f:
                events.append(f"A{a} ")
            else:
                if not (pc == 0x3c10a5b):
                    raise AssertionError()
                events.append(f"C{a},{b},{c} ")
            for reg in x.VOLATILE + (x.RDX,):
                r[reg] = x.POISON
            r[x.RAX] = dst
            pc += i.size
        else:
            pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("slice did not exit")


def oracle(tag, src, n, dst):
    side = bytearray(176)
    for off, value in [(96,tag), (104,src), (112,n)]:
        side[off:off+8] = value.to_bytes(8, "little")
    result = start(side, 1, dst)
    if isinstance(result, str):
        return result
    return "".join(result) + ("N" if r[x.R12] == 1<<63 else f"H{r[x.R12]},{r[x.R13]}")


if __name__ == "__main__":
    high = 1<<63
    lengths = sorted({0, 1, 2, 2**64-1} | {(1<<k)+j for k in range(57,64) for j in (-1,0,1)})
    cases = [(w, oracle(*w)) for w in itertools.product(
        [0, 1, high-1, high, high+1], [8, high+16], lengths, [0, 4096, high+8])]
    compare(q, cases, "length > i64::MAX as u64 / 32", "bytes > i64::MAX as u64")
