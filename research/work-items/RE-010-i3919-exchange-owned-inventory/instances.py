"""RE-010 issue 3919, rules 15 and 16: compare the bodies that the README describes.

Masked instruction similarity (external branch targets and rip displacements masked) between the copies and the
perp and spot instances of impl_trading.rs:401, and the operand differences between 0x5af2180 and 0x5af3990.
Nothing from the captured program is executed.
"""
import difflib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import inventory as I

HEX = re.compile(r"0x[0-9a-f]+")


def masked(start):
    end, at = I.ENDS[start], I.TEXT[2] + start - I.TEXT[0]
    out = []
    for _, _, name, op in I.CS.disasm_lite(I.BLOB[at:at + end - start], start):
        if (name == "call" or name[0] == "j") and op.startswith("0x"):
            op = "X"
        elif "rip" in op:
            op = I.RIP.sub("[rip]", op)
        out.append(name + " " + op)
    return out


def main():
    pairs = [(0x2C6A640, 0x55F7090), (0x2C6A640, 0x55F7E00), (0x2C6B3B0, 0x55F8B70), (0x2C6B3B0, 0x55F9290),
             (0x2C6A640, 0x2C6B3B0)]
    for a, b in pairs:
        x, y = masked(a), masked(b)
        ratio = difflib.SequenceMatcher(None, x, y, autojunk=False).ratio()
        print("similarity 0x%x 0x%x instructions %d %d ratio %.3f" % (a, b, len(x), len(y), ratio))
    x, y = masked(0x5AF2180), masked(0x5AF3990)
    diffs = []
    for p, q in zip(x, y):
        if p != q:
            diffs.append(sorted({u - v for u, v in zip(map(lambda t: int(t, 16), HEX.findall(p)),
                                                       map(lambda t: int(t, 16), HEX.findall(q))) if u != v}))
    print("0x5af2180 0x5af3990 instructions %d %d differing %d operand deltas %s" % (
        len(x), len(y), len(diffs), sorted({hex(d) for ds in diffs for d in ds})))

    receiver()


def listing(start):
    end, at = I.ENDS[start], I.TEXT[2] + start - I.TEXT[0]
    return [(a, n + " " + o) for a, _, n, o in I.CS.disasm_lite(I.BLOB[at:at + end - start], start)]


def receiver():
    """Rule 17: the order batch receiver. The wrapper passes its fourth argument (rcx, kept at [rsp+0x10]) to the batch
    in rsi; the batch keeps rsi at [rsp+0x18] and reads fields through it; the second copy reads them 0xb70 higher."""
    for a, text in listing(0x59D68F0):
        if "[rsp + 0x10]" in text or a == 0x59D6AD9:
            print("wrapper 0x%x %s" % (a, text))
    x, y = listing(0x5561980), listing(0x55650B0)
    for i, ((a, p), (b, q)) in enumerate(zip(x, y)):
        if "[rsp + 0x18], rsi" in p:
            print("batch 0x%x %s" % (a, p))
        if p != q and "rip" not in p and p.split()[0] == q.split()[0] and not (
                p.split()[0] == "call" or p[0] == "j"):
            print("batch 0x%x %s | 0x%x %s | preceded by %s" % (a, p, b, q, x[i - 1][1] if "rsp + 0x18" in x[i - 1][1]
                                                                else x[i - 2][1]))


if __name__ == "__main__":
    main()
