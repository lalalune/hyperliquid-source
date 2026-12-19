"""Re-derive the claims of RE-002-node115-deque-pair-vec-drop from the pinned node #115 binary. Offline; nothing is
executed.

1. tools/packet.py --check: byte comparison outside relocation fields, field outcomes, one-bit and one-byte-shift
   controls for the three <Vec<T> as Drop>::drop windows.
2. The target-side layout facts the README states, for all three copies, and the shape of the six unmatched
   from_iter copies (0x2344d70 family) that the README reports as not yet reproduced.
"""
import json, struct, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET / "tools"))
import packet as P  # noqa: E402
from relnode import Node  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402

MD = Cs(CS_ARCH_X86, CS_MODE_64)
# copy start -> (B-tree IntoIter drop, inner pair slice drop, landing-pad element drop)
VEC_DROPS = {0x2324580: (0x2483990, 0x24abca0, 0x23050b0), 0x3da5080: (0x3938810, 0x452d3a0, 0x3d89c10),
             0x5b4f8c0: (0x5255190, 0x57d8de0, 0x5b16b30)}
# from_iter copy -> outer pair slice drop it calls; landing-pad Vec drop it calls
FROM_ITER = {0x2344d70: (0x24af750, 0x23064a0), 0x2347330: (0x24ae4a0, 0x2305050)}
FROM_ITER_ALL = (0x2344d70, 0x2347330, 0x234f6c0, 0x2364270, 0x2365570, 0x2368630)


def ins(node, va):
    return next(MD.disasm(node.at(va, 16), va))


def text(node, va):
    i = ins(node, va); return (i.mnemonic + " " + i.op_str).strip()


def main():
    P.check(PACKET, json.loads((PACKET / "packet.json").read_text()))
    node = Node()
    base = 0x2324580; n = node.fde[base] - base
    for va, (it, inner, elem) in VEC_DROPS.items():
        assert node.fde[va] - va == n == 404, hex(va)
        o = lambda off: text(node, va + off)
        # Vec length at +0x10, buffer at +8; elements walked with a 0x38 stride.
        assert o(0xe) == "mov r13, qword ptr [rdi + 0x10]" and o(0x1b) == "mov rbx, qword ptr [rdi + 8]"
        assert o(0x1f) == "add rbx, 0x38" and o(0x86) == "add rbx, 0x38"
        # Element word +0x18 (rbx-0x20) is a VecDeque capacity; its niche value (neg overflows: 1 << 63) selects the
        # B-tree map variant {root +0x20, height +0x28, length +0x30}, dropped as an IntoIter by a direct call.
        assert o(0x93) == "mov rsi, qword ptr [rbx - 0x20]" and o(0x9a) == "neg rax" and ins(node, va + 0x9d).mnemonic == "jo"
        assert o(0x30) == "mov rcx, qword ptr [rbx - 0x18]" and o(0x3d) == "mov rdx, qword ptr [rbx - 0x10]"
        assert o(0x41) == "mov rax, qword ptr [rbx - 8]" and o(0x81) == "call %#x" % it
        # Deque variant: buffer +0x20, head +0x28, length +0x30; both ring slices of 0x58-byte inner pairs are
        # dropped by the inner slice drop, then the buffer of capacity * 0x58 bytes is freed.
        assert o(0xe5) == "imul rdi, rax, 0x58" and o(0xef) == "call %#x" % inner and o(0xfa) == "call %#x" % inner
        assert o(0x110) == "imul rsi, rax, 0x58" and o(0x17c) == "call %#x" % elem
    # The three copies differ only in their call and GOT displacements.
    ref = list(MD.disasm(node.at(base, n), 0))
    for va in VEC_DROPS:
        got = list(MD.disasm(node.at(va, n), 0))
        diff = [a.address for a, b in zip(ref, got) if a.bytes != b.bytes]
        assert len(got) == len(ref) and all(ref_i.mnemonic in ("call", "mov") for ref_i in ref if ref_i.address in diff), hex(va)
        assert all(a.mnemonic == "call" or "rip" in a.op_str for a in ref if a.address in diff), hex(va)
    # Unmatched from_iter family: six 1,133-byte FDEs, equal outside call/GOT displacements, each allocating
    # len * 0x38 bytes (overflow bound 0x249249249249249) and dropping the outer pair slice it does not move.
    fi = node.fde[0x2344d70] - 0x2344d70; ref = list(MD.disasm(node.at(0x2344d70, fi), 0))
    for va in FROM_ITER_ALL:
        assert node.fde[va] - va == fi == 1133
        got = list(MD.disasm(node.at(va, fi), 0))
        assert len(got) == len(ref) and all(a.mnemonic == "call" or "rip" in a.op_str for a, b in zip(ref, got) if a.bytes != b.bytes)
        assert text(node, va + 0x15) == "imul rsi, rbx, 0x38" and text(node, va + 0x19) == "movabs rax, 0x249249249249249"
    for va, (slice_drop, vec_drop) in FROM_ITER.items():
        assert text(node, va + 0x329) == "call %#x" % slice_drop and text(node, va + 0x3a2) == "call %#x" % vec_drop
    print("verify: target observations hold for 3 Vec drops and 6 unmatched from_iter copies")


if __name__ == "__main__":
    main()
