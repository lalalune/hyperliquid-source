#!/usr/bin/env python3
"""Print the #115 instructions of 0x5378220 that set up the signer chain and copy the chain item
(read-only use of the captured binary)."""
import sys
from pathlib import Path

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify  # noqa: E402

RANGES = [(0x5378254, 0x5378320, "chain setup: a (First) and b (Second) payloads"),
          (0x5378360, 0x53783e5 + 0x12, "b path of Chain::next and the voter copy"),
          (0x537860a, 0x537864e + 2, "a path of Chain::next")]


def main():
    code = verify.target_body()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(md.disasm(code, verify.START))
    for lo, hi, title in RANGES:
        print("%s %x..%x" % (title, lo, hi))
        for i in insns:
            if lo <= i.address < hi:
                print("  %x %s %s" % (i.address, i.mnemonic, i.op_str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
