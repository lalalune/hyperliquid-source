"""Static observations for the node 115 order-row conversion pair: direct callers, direct callees and twin equality.

Reads artifacts/node/115/hl-node only. Nothing is run.
"""
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(REPO / "research/work-items/RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(REPO / "tools"))
from dispatch import Target, sha
import elf_index

PAIR = [(0x58E9E20, 2729), (0x58EA8D0, 2729)]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def norm(body, base):
    rows = []
    for i in MD.disasm(body, base):
        o = re.sub(r"rip [+-] 0x[0-9a-f]+", "rip", i.op_str)
        if i.mnemonic == "call" or i.mnemonic.startswith("j"):
            o = re.sub(r"0x[0-9a-f]+", "L", o)
        rows.append(i.mnemonic + " " + o)
    return rows


def main():
    t = Target()
    node = t.data
    print("node 115", sha(node))
    text = [s for s in elf_index.sections(node) if s["name"] == ".text"][0]
    data = node[text["offset"]:text["offset"] + text["size"]]
    bodies = []
    for start, size in PAIR:
        body = t.body(start)
        print(hex(start), "FDE body", len(body), "expected", size, sha(body))
        bodies.append(body)
        callers = []
        for m in re.finditer(b"\xe8", data):
            k = m.start()
            if text["address"] + k + 5 + int.from_bytes(data[k + 1:k + 5], "little", signed=True) == start:
                callers.append(hex(text["address"] + k))
        print("  direct E8 callers", " ".join(callers))
        callees = [i.op_str for i in MD.disasm(body, start) if i.mnemonic == "call" and i.op_str.startswith("0x")]
        print("  direct callees", " ".join(callees))
    a, b = norm(bodies[0], PAIR[0][0]), norm(bodies[1], PAIR[1][0])
    print("twin instructions", len(a), len(b), "equal with rip and branch targets replaced", sum(x == y for x, y in zip(a, b)))


if __name__ == "__main__":
    main()
