"""Re-derive the claims of RE-002-node115-core-debug-partials from the pinned node #115 binary. Offline; nothing is executed.

1. tools/packet.py --check: every record's compiled body equals the target FDE outside its relocation fields,
   every field has an outcome, one-bit and one-byte-shift controls are rejected, and each superseded
   partial window is gone from the registry while its prior body still differs.
2. The target-side observations the README states: variant names and lengths, tag tests and field formatters.
"""
import json, struct, sys
from pathlib import Path
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET / "tools"))
import packet as P  # noqa: E402
from relnode import Node  # noqa: E402


def main():
    cfg = json.loads((PACKET / "packet.json").read_text())
    P.check(PACKET, cfg)
    node = Node()
    s = lambda va, n: node.at(va, n)

    def rip(at, length, disp_at):  # destination of the RIP-relative operand of the instruction at `at`
        return at + length + struct.unpack_from("<i", s(at, length), disp_at)[0]

    # 0x294a7e0: "AddrParseError" (14) and the AddrKind name-length table 2,4,4,6,8,8.
    assert s(rip(0x294a7ff, 7, 3), 14) == b"AddrParseError" and s(0x294a806, 5) == b"\xba\x0e\x00\x00\x00"
    assert struct.unpack("<6Q", s(rip(0x294a84d, 7, 3), 48)) == (2, 4, 4, 6, 8, 8)
    # 0x1584de0: InvalidIndex (12) when the first word is i64::MIN (cmp 0,[rax]; jno), else InvalidWord (11).
    assert s(0x1584df2, 7) == bytes.fromhex("31c9483b08716f")
    assert s(rip(0x1584e0d, 7, 3), 12) == b"InvalidIndex" and s(rip(0x1584e78, 7, 3), 11) == b"InvalidWord"
    assert rip(0x1584e56, 5, 1) == 0x15eac20 and rip(0x1584ec1, 5, 1) == 0x1500860
    # 0x241f7d0 / 0x241fd30: cmp dword [rax], 2 selects Static (payload +8), else Trailing (payload +0).
    for base, a, b in ((0x241f7d0, 0x241f6f0, 0x2d47f50), (0x241fd30, 0x241ef70, 0x2d47e90)):
        assert s(base + 0x12, 3) == b"\x83\x38\x02"
        assert s(rip(base + 0x2b, 7, 3), 6) == b"Static" and s(rip(base + 0x96, 7, 3), 8) == b"Trailing"
        assert rip(base + 0x74, 5, 1) == a and rip(base + 0xdf, 5, 1) == b
    # 0x2d48d20 / 0x2d49140: cmp dword [rcx], 1 selects Px, else Pct; both payloads at +8.
    for base, a, b in ((0x2d48d20, 0x26a1110, 0x2c7c7e0), (0x2d49140, 0x26a0db0, 0x2c7c7e0)):
        assert s(base + 0x12, 7) == b"\x48\x8d\x41\x08\x83\x39\x01"
        assert s(rip(base + 0x2b, 7, 3), 2) == b"Px" and s(rip(base + 0x96, 7, 3), 3) == b"Pct"
        assert rip(base + 0x74, 5, 1) == a and rip(base + 0xdf, 5, 1) == b
    print("verify: target observations hold for 6 functions")


if __name__ == "__main__":
    main()
