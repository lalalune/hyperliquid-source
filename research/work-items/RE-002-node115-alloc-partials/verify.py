"""Re-derive the claims of RE-002-node115-alloc-partials from the pinned node #115 binary. Offline; nothing is executed.

1. tools/packet.py --check: byte comparison outside relocation fields, field outcomes, one-bit and one-byte-shift
   controls, and the superseded partial windows are gone while their prior bodies still differ.
2. The target-side layout facts the README states.
"""
import json, struct, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET / "tools"))
import packet as P  # noqa: E402
from relnode import Node  # noqa: E402


def main():
    P.check(PACKET, json.loads((PACKET / "packet.json").read_text()))
    node = Node(); s = node.at
    rel = lambda at, n, d: at + n + struct.unpack_from("<i", s(at, n), d)[0]
    sdallocx = node.ptr[0x64df4a0]
    # 0x2de7030: Poll tag byte at +0 (non-zero: nothing to drop); word +8 zero selects the inner Result, whose
    # thin error pointer at +0x10 is dropped through slot 0 of the vtable it points to (jmp [rax], rax = [rbx]);
    # otherwise +0x10/+0x18 is a nullable Box<dyn Any + Send> (drop slot 0, size +8, align +0x10, sdallocx).
    if not (s(0x2de7035, 3) == bytes.fromhex("803f00") and s(0x2de7040, 5) == bytes.fromhex("48837f0800")):
        raise AssertionError()
    if not (s(0x2de7045, 4) == bytes.fromhex("488b5f10") and s(0x2de7050, 4) == bytes.fromhex("4c8b7f18")):
        raise AssertionError()
    if not (s(0x2de7095, 6) == bytes.fromhex("488b034889df") and s(0x2de70a0, 2) == bytes.fromhex("ff20")):
        raise AssertionError()
    if not (rel(0x2de708a, 6, 2) == rel(0x2de70c9, 6, 2) == 0x64df4a0):
        raise AssertionError()
    # 0x15ae6e0: make_mut of an ArcInner of 0xa0 bytes (T = 0x90 bytes); shared case calls 0x15c2b10
    # (clone_from_ref_in) and releases the old Arc through the GOT slot 0x64dfd80, which holds 0x2e8a280.
    if not (s(0x15ae6f6, 5) == bytes.fromhex("f0480fb111") and rel(0x15ae71a, 5, 1) == 0x15c2b10):
        raise AssertionError()
    if not (rel(0x15ae72b, 6, 2) == 0x64dfd80 and node.ptr[0x64dfd80] == 0x2e8a280):
        raise AssertionError()
    if not (s(0x15ae749, 5) == bytes.fromhex("bfa0000000") and s(0x15ae776, 5) == bytes.fromhex("ba90000000")):
        raise AssertionError()
    # 0x2e8a280: drop_slow drops the Option<map> (tag at ArcInner+0x30, map at +0x38) with a direct call to
    # 0x2e8ac00, then releases the weak count and frees 0xa0 bytes through the sdallocx slot.
    if not (s(0x2e8a287, 5) == bytes.fromhex("48837b3000") and s(0x2e8a28e, 4) == bytes.fromhex("488d7b38")):
        raise AssertionError()
    if not (rel(0x2e8a292, 5, 1) == 0x2e8ac00 and s(0x2e8a2a4, 5) == bytes.fromhex("bea0000000")):
        raise AssertionError()
    if not (rel(0x2e8a2b5, 6, 2) == 0x64df4a0 and sdallocx == node.ptr[0x64df4a0]):
        raise AssertionError()
    # 0x2323810: Vec clone with 24-byte elements; the element loop increments the count before advancing the
    # source pointer (inc rbx; add r14, 0x18), the order String::clone gives and Vec<u8>::clone does not.
    if not (s(0x2323834, 12) == bytes.fromhex("488d04ed00000000488d3c40")):
        raise AssertionError()
    if not (s(0x2323876, 7) == bytes.fromhex("48ffc34983c618") and rel(0x232393f, 5, 1) == 0x22fabb0):
        raise AssertionError()
    print("verify: target observations hold for 4 functions")


if __name__ == "__main__":
    main()
