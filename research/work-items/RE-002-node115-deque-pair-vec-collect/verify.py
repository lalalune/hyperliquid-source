"""Re-derive the claims of RE-002-node115-deque-pair-vec-collect from the pinned node #115 binary. Offline; nothing is
executed.

1. tools/packet.py --check: byte comparison outside relocation fields, field outcomes, one-bit and one-byte-shift
   controls for the six Vec::from_iter(vec_deque::IntoIter) windows.
2. Target-side facts the README states: six 1,133-byte FDEs with the same instructions apart from call and
   rip-relative displacements, a 0x38-byte element stride, and per copy the outer pair slice drop and the
   landing-pad Vec drop it calls.
"""
import json, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET / "tools"))
import packet as P  # noqa: E402
from relnode import Node  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402

MD = Cs(CS_ARCH_X86, CS_MODE_64)
SHARD = "research/byte-windows/dep-rust-alloc-deque-pair-vec-collect.json"
# copy start -> (outer pair slice drop called at +0x329, Vec drop called in the landing pad at +0x3a2)
COPIES = {0x2344d70: (0x24af750, 0x23064a0), 0x2347330: (0x24ae4a0, 0x2305050), 0x234f6c0: (0x24b0040, 0x2306b50),
          0x2364270: (0x24b16a0, 0x2307630), 0x2365570: (0x24afd60, 0x2306880), 0x2368630: (0x24b11f0, 0x2307350)}


def text(node, va):
    i = next(MD.disasm(node.at(va, 16), va)); return (i.mnemonic + " " + i.op_str).strip()


def verify():
    P.check(PACKET, json.loads((PACKET / "packet.json").read_text()))
    node = Node()
    base = 0x2344d70; n = node.fde[base] - base; ref = list(MD.disasm(node.at(base, n), 0))
    for va, (slice_drop, vec_drop) in COPIES.items():
        assert node.fde[va] - va == n == 1133, hex(va)
        got = list(MD.disasm(node.at(va, n), 0))
        assert len(got) == len(ref) and all(a.mnemonic == "call" or "rip" in a.op_str
                                            for a, b in zip(ref, got) if a.bytes != b.bytes), hex(va)
        # len * 0x38 bytes are allocated; the bound is isize::MAX / 0x38.
        assert text(node, va + 0x15) == "imul rsi, rbx, 0x38" and text(node, va + 0x19) == "movabs rax, 0x249249249249249"
        assert text(node, va + 0x329) == "call %#x" % slice_drop and text(node, va + 0x3a2) == "call %#x" % vec_drop
    print("verify: target observations hold for 6 from_iter copies")


if __name__ == "__main__":
    verify()
