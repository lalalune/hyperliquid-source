"""Re-derive the claims of RE-002-node115-core-drop-partials from the pinned node #115 binary. Offline; nothing is executed.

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
    # 0x29e8e80: drop(rdi + 0x18) and drop(rdi + 0x50), both by 0x29e7ff0; 0x29e7ff0 starts with the DrainProducer
    # take: ptr <- 8 (dangling), len <- 0.
    assert s(0x29e8e87, 4) == b"\x48\x83\xc7\x18" and s(0x29e8e90, 4) == b"\x48\x83\xc3\x50"
    assert rel(0x29e8e8b, 5, 1) == rel(0x29e8e9e, 5, 1) == rel(0x29e8ead, 5, 1) == 0x29e7ff0
    assert s(0x29e8005, 7) == bytes.fromhex("48c70708000000") and s(0x29e800c, 8) == bytes.fromhex("48c7470800000000")
    # Callers of 0x29e8e80 inside the registered rayon StackJob::execute windows.
    assert rel(0x2a1059a, 5, 1) == rel(0x2a173f1, 5, 1) == 0x29e8e80
    # 0x29e7670 / 0x29e8ff0: Vec at ArcInner+0x10; row stride 0x30 / 0x40, buffer capacity at +0 / +0x10.
    assert s(0x29e767c, 8) == bytes.fromhex("488b5f184c8b7f20") and s(0x29e7689, 4) == bytes.fromhex("4c8d6308")
    assert s(0x29e76a0, 4) == bytes.fromhex("4983c430") and s(0x29e76c7, 8) == bytes.fromhex("48c1e004488d3440")
    assert s(0x29e9009, 4) == bytes.fromhex("4c8d6318") and s(0x29e9020, 4) == bytes.fromhex("4983c440")
    assert s(0x29e9047, 4) == bytes.fromhex("48c1e606")
    # 0x2ddd5b0: neg/jo tests i64::MIN (Err); Ok frees cap << 4; Err box of 0x28 with tag 1 -> 0x2df7230.
    assert s(0x2ddd5ba, 5) == bytes.fromhex("48f7d8700a") and s(0x2ddd5f7, 4) == bytes.fromhex("49c1e604")
    assert s(0x2ddd5cc, 6) == bytes.fromhex("41be28000000") and rel(0x2ddd601, 5, 1) == 0x2df7230
    print("verify: target observations hold for 4 functions")


if __name__ == "__main__":
    main()
