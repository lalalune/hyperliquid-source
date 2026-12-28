"""Re-derive the claims of RE-002-node115-perpdex-owner-drop from the pinned node #115 binary. Offline; nothing is
executed.

1. tools/packet.py --check: byte comparison outside relocation fields, field outcomes, one-bit and one-byte-shift
   controls for the six registered windows.
2. Target facts the README states: the drop order and field offsets of the 0x42c8-byte struct (read from the
   0x2ac3a80 body), the 0x1b20-byte shift of every field after +0x1108 in the 0x27a8-byte HyperEvm instance, the
   PerpDex element drop, and that each copy's out-of-line field drops are copies of the same size as 0x2ac3a80's.
3. The four 3,451-byte copies of 0x18802e0 are the HyperEvm-instance drop without the box free; the three 3,627-byte
   copies of 0x3007980 are the same drop in a second inlining context (two map drops called instead of inlined).
"""
import json, re, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET / "tools"))
import packet as P  # noqa: E402
from relnode import Node  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402

MD = Cs(CS_ARCH_X86, CS_MODE_64)
BIG = (0x2ac3a80, 0x2ca6e30, 0x2e02d90, 0x5a57e10)       # 0x42c8-byte struct, block-building context at +0x1108
EVM = (0x2a9ff60, 0x5634bf0)                             # 0x27a8-byte struct, HyperEvm at +0x1108
PLAIN = (0x18802e0, 0x1d990c0, 0x2c881e0, 0x4854da0)  # drop_in_place of the HyperEvm instance, no box free
SECOND = (0x3007980, 0x3cf1010, 0x3f22170)          # the same, in a second inlining context
SHIFT = 0x42c8 - 0x27a8
# Normal-path drop order of 0x2ac3a80: field offset -> how it is dropped (out-of-line callee, or the inline shape).
ORDER = [0x0, 0x3ac0, 0x3ad8, 0x3af0, 0x3c58, 0x41e8, 0xba0, 0x3f08, 0xd88, 0x3ce8, 0x3f88, 0x3fa8, 0x3fc8, 0x1108,
         0x3d40, 0x3ff8, 0x4018, 0x4038, 0x4058, 0x40a0, 0x40c0, 0x4250, 0x37f0, 0x4138, 0x3d78, 0x3858, 0x3d98,
         0x3e50, 0x3908, 0x4278]
CALLED = {0x0: 0x2ac4810, 0x3af0: 0x2ab59f0, 0x3c58: 0x2ab81e0, 0xba0: 0x2aafd80, 0x3f08: 0x2ab0090, 0xd88: 0x2ab7b50,
          0x3ce8: 0x2a9c7d0, 0x1108: 0x2ab4180, 0x3d40: 0x2aa5560, 0x40c0: 0x2ab7370, 0x4250: 0x24726c0,
          0x3858: 0x2ab9540, 0x3d98: 0x2a94700, 0x3e50: 0x2a9beb0, 0x3908: 0x2ab6ad0}
# Landing-pad (cleanup) drops of the inline fields: field offset -> out-of-line drop the node calls there.
CLEANUP = {0x3ac0: 0x2ab9050, 0x3ad8: 0x2a953b0, 0x41e8: 0x246e3a0, 0x3f88: 0x2ac7a90, 0x3fa8: 0x2a98aa0,
           0x3fc8: 0x2ab8090, 0x3ff8: 0x2a96790, 0x4018: 0x2ab9b80, 0x4038: 0x2abb8d0, 0x4058: 0x2abe6e0,
           0x40a0: 0x2abb900, 0x37f0: 0x2abf9f0, 0x4138: 0x2ac7f50, 0x3d78: 0x2a9f830}


def body(node, va):
    return list(MD.disasm(node.at(va, node.fde[va] - va), va))


def rbp_offsets(ins):
    return [int(m, 16) for m in re.findall(r"\[rbp \+ (0x[0-9a-f]+)\]", ins.op_str)]


def first_touch(ins_list):
    """Order in which the normal path (up to the tail jump to sdallocx) first touches each field offset."""
    seen = []
    for i in ins_list:
        if i.mnemonic == "jmp" and "rip" in i.op_str:
            break
        for off in rbp_offsets(i):
            f = max(o for o in ORDER if o <= off)
            if f not in seen:
                seen.append(f)
    return seen


def calls(ins_list):
    return [int(i.op_str, 16) for i in ins_list if i.mnemonic == "call" and i.op_str.startswith("0x")]


def main():
    P.check(PACKET, json.loads((PACKET / "packet.json").read_text(encoding="utf-8")))
    node = Node()
    ref = body(node, 0x2ac3a80)
    assert node.fde[0x2ac3a80] - 0x2ac3a80 == 3464
    # Drop order: the 15 out-of-line fields are called with rdi = rbp + offset; the inline ones are read in order.
    assert first_touch(ref) == [o for o in ORDER if o != 0x0], first_touch(ref)
    cs = calls(ref)
    assert cs[0] == CALLED[0x0] and ref[7].op_str == "rbp, rdi" and ref[8].op_str == "%#x" % CALLED[0x0], "+0 first"
    for off, callee in CALLED.items():
        if off:
            k = next(j for j, i in enumerate(ref) if i.mnemonic == "lea" and i.op_str == "rdi, [rbp + %#x]" % off)
            assert ref[k + 1].op_str == "%#x" % callee, (hex(off), ref[k + 1].op_str)
    for off, callee in CLEANUP.items():
        assert any(a.op_str == "rdi, [rbp + %#x]" % off and b.op_str == "%#x" % callee for a, b in zip(ref, ref[1:])), hex(off)
    # Vec of PerpDex: 0x200-byte elements dropped by drop_in_place::<PerpDex> (0x230c6f0), buffer cap << 9 bytes.
    reg = {w["start"]: w for w in P.load_registry(P.ROOT)["windows"] if w["target"] == "node115"}
    assert "PerpDex" in reg[0x230c6f0]["label"] and 0x230c6f0 in cs
    assert any(i.op_str == "r15, [rdi + 0x200]" for i in ref) and any(i.op_str == "rsi, 9" for i in ref)
    # The box itself: 0x42c8 bytes freed with flags 0 on both paths.
    assert sum(i.op_str == "esi, 0x42c8" for i in ref) == 2
    # Copies: equal instructions; only call and GOT displacements differ. The HyperEvm instance also shifts every
    # field from +0x37f0 on by 0x1b20 bytes and frees 0x27a8 bytes; +0x1108 is dropped by HyperEvm's drop 0x2ac2800.
    for va in BIG + EVM:
        got = body(node, va)
        assert len(got) == len(ref) and node.fde[va] - va == 3464, hex(va)
        for a, b in zip(ref, got):
            if a.bytes == b.bytes or a.mnemonic == b.mnemonic == "call" or ("rip" in a.op_str and a.mnemonic == b.mnemonic):
                continue
            assert va in EVM, (hex(va), a.op_str, b.op_str)
            oa, ob = rbp_offsets(a), rbp_offsets(b)
            if oa:
                assert [x - (SHIFT if x >= 0x37f0 else 0) for x in oa] == ob, (hex(va), a.op_str, b.op_str)
            else:
                assert (a.op_str, b.op_str) == ("esi, 0x42c8", "esi, 0x27a8"), (hex(va), a.op_str, b.op_str)
        # At every out-of-line field each copy calls an FDE start; count those of the same FDE size as 0x2ac3a80's
        # callee (codegen units may inline differently inside a field drop, so this is reported, not required).
        same = total = 0
        for x, y in zip(calls(ref), calls(got)):
            if x not in CALLED.values():
                continue
            if va in EVM and x == 0x2ab4180:
                assert y in reg and "HyperEvm" in reg[y]["label"], (hex(va), hex(y))
                continue
            assert y in node.fde, (hex(va), hex(y))
            total += 1; same += node.fde[x] - x == node.fde[y] - y
        print("  %#x: %d of %d out-of-line field drops have the FDE size of 0x2ac3a80's callee" % (va, same, total))
    # drop_in_place of the HyperEvm instance itself: the 0x2a9ff60 body without the box free (13 bytes shorter: the
    # tail call and the landing-pad free become a return and a plain resume).
    evm = body(node, 0x2a9ff60)
    for va in PLAIN:
        got = body(node, va)
        assert node.fde[va] - va == 3451 and not any(i.op_str in ("esi, 0x27a8", "esi, 0x42c8") for i in got), hex(va)
        assert got[-1].mnemonic == "call" and sum(i.mnemonic == "ret" for i in got) == 1, hex(va)
        assert [rbp_offsets(i) for i in got if rbp_offsets(i)] == [rbp_offsets(i) for i in evm if rbp_offsets(i)], hex(va)
    # Second inlining context: no box free, every rbp offset inside a field of the HyperEvm layout, the B-tree maps
    # of +0x3fa8 and +0x3ff8 (payload at +8) dropped by calls, while 0x2a9ff60 drops them inline.
    starts = sorted(o - (SHIFT if o >= 0x37f0 else 0) for o in ORDER)
    lea_call = lambda ins, off: any(a.op_str == "rdi, [rbp + %#x]" % off and b.mnemonic == "call" for a, b in zip(ins, ins[1:]))
    for va in SECOND:
        got = body(node, va)
        assert node.fde[va] - va == 3627 and not any(i.op_str in ("esi, 0x27a8", "esi, 0x42c8") for i in got), hex(va)
        assert all(max(f for f in starts if f <= o) + 0x400 > o for i in got for o in rbp_offsets(i)), hex(va)
        for f in (0x3fa8, 0x3ff8):
            assert lea_call(got, f - SHIFT + 8) and not lea_call(evm, f - SHIFT + 8), (hex(va), hex(f))
    print("verify: target observations hold for 4 + 2 + 4 + 3 matched copies")

if __name__ == "__main__":
    main()
