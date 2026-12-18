"""Rebuild the bridge batch-21 and batch-23 probes and print the compiled symbol each of their verify scripts pairs with
the held windows 0x3da3970, 0x3da77d0 and 0x4557cc0. The verify scripts are run unchanged except for one injected line
that records (address, symbol) when a body is accepted; each anchor must occur exactly once."""
import re
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
WANTED = {0x3da3970, 0x3da77d0, 0x4557cc0}
RUNS = [
    ("research/work-items/RE-011-node115-bridge-identity-batch-23/verify.py",
     "matched.update(fits[0][0])",
     "matched.update(fits[0][0]); [SYMS.append((v, k)) for k, v in fits[0][1].items()]"),
    ("research/work-items/RE-011-node115-bridge-identity-batch-21/verify.py",
     "matched[symbol, start] = (body, target, rows)",
     "matched[symbol, start] = (body, target, rows); SYMS.append((start, symbol))"),
]


def item(symbol):
    return re.sub(r"17h[0-9a-f]{16}E$", "", symbol)


def main():
    found = {}
    for rel, anchor, patched in RUNS:
        path = ROOT / rel
        src = path.read_text()
        if src.count(anchor) != 1:
            raise SystemExit("anchor not found once in " + rel)
        syms = []
        sys.argv = [str(path)]
        scope = dict(__name__="__main__", __file__=str(path), SYMS=syms)
        exec(compile(src.replace(anchor, patched), str(path), "exec"), scope)
        for start, symbol in syms:
            if start in WANTED:
                found.setdefault(start, set()).add(item(symbol))
    if set(found) != WANTED:
        raise SystemExit("not paired: " + ", ".join(hex(a) for a in sorted(WANTED - set(found))))
    for start in sorted(found):
        if len(found[start]) != 1:
            raise SystemExit(hex(start) + ": more than one function item " + str(sorted(found[start])))
        print("PAIRED", hex(start), found[start].pop())


if __name__ == "__main__":
    main()
