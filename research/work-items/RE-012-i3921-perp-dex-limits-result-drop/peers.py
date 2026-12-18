"""Show that the perpDexLimits result destructor has two byte-shape peers. Static; runs no node code.

Each FDE is disassembled; call and branch targets and rip-relative operands are resolved to node
addresses (self-relative inside the function). Equal sequences mean identical code with the same
callees and data. Only 0x29e4f80 is claimed by this packet.
"""
from pathlib import Path
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rebuild_match as R  # noqa: E402

PEERS = (0x29E4F80, 0x29E76F0, 0x29EA8E0)


def shape(node, md, a):
    out = []
    for i in md.disasm(node.read(a, node.fdes[a] - a), a):
        if (i.mnemonic == "call" or i.mnemonic.startswith("j")) and i.op_str.startswith("0x"):
            t = int(i.op_str, 16)
            out.append((i.mnemonic, "self+%#x" % (t - a) if a <= t < node.fdes[a] else "%#x" % t))
        elif "rip" in i.op_str:
            out.append((i.mnemonic, "%#x" % (i.address + i.size + i.disp)))
        else:
            out.append((i.mnemonic, i.op_str))
    return out


def main():
    node = R.Node()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ref = shape(node, md, PEERS[0])
    for a in PEERS:
        s = shape(node, md, a)
        print("%#x..%#x %d B, %d instructions, equal to 0x29e4f80 after resolving targets: %s, callers %s" % (
            a, node.fdes[a], node.fdes[a] - a, len(s), s == ref, [hex(c) for c in node.calls_to(a)]))


if __name__ == "__main__":
    main()
