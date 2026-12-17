"""Replay #115 root and selected-command version labels from ELF data."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
STAMP = b"28076c144c66d3f34ca321ac85ca19f461ade137|2026-10-25 16:48:13 +0800|uncommitted=false"


def edge(data, at, opcode, target):
    if rip_target(data, at, bytes.fromhex(opcode), len(opcode) // 2 + 4) != target:
        raise ValueError(f"binding at {at:#x} changed")


def check(data):
    # The root's constructor clears long-version, and the factory's wrapper
    # publishes the version pointer and length after app assembly.
    fixed(data, 0x163A4E6, "48c787a000000000000000")
    edge(data, 0x564DE78, "488d05", 0x92A8D9)
    fixed(data, 0x564DE7F, "4889839000000048c7839800000054000000")
    if read_va(data, 0x92A8D9, 84) != STAMP:
        raise ValueError("root stamp changed")

    # The L4 constructor writes its selected version into the same short field.
    edge(data, 0x564E28D, "4c8d2d", 0x92ACB8)
    fixed(data, 0x5651BD8, "4c89ac24f000000048c78424f800000005000000")
    edge(data, 0x5651BFF, "ff15", 0x64E1DA0)
    fixed(data, 0x92ACB8, "302e312e30")
    fixed(data, 0x92A890, "686c2d6e6f6465")
    fixed(data, 0x92AD4F, "636f6d707574652d6c342d736e617073")
    fixed(data, 0x5650FAE, "c74010686f7473")

    # Long and short routes pass distinct markers to the common formatter.
    fixed(data, 0x1638315, "b8766572733302b973696f6e334a0309c1753d")
    fixed(data, 0x1638350, "ba01000000")
    edge(data, 0x1638355, "e8", 0x1639750)
    fixed(data, 0x1637EA5, "c7834c02000056000000")
    fixed(data, 0x16304BB, "413bae4c020000")
    fixed(data, 0x16304E2, "31d2")
    edge(data, 0x16304E4, "e8", 0x1639750)
    fixed(data, 0x163986E, "498b87a0000000b9a80000004885c0753c")
    fixed(data, 0x163987F, "498b8790000000b998000000")
    fixed(data, 0x1639895, "498b8790000000b998000000")
    fixed(data, 0x16398BB, "498b0c0f")

    # The actual recursive parse receives the child after its qualified name
    # was written, and the version formatter converts embedded spaces.
    edge(data, 0x1633D28, "488d0d", 0x46CB29)
    fixed(data, 0x46CB29, "20")
    fixed(data, 0x1633DFD, "498d5e38")
    fixed(data, 0x1633E3A, "f30f7f03")
    edge(data, 0x1633E56, "e8", 0x1630C90)
    fixed(data, 0x1639DC2, "bf2d000000")
    fixed(data, 0x1639DD6, "4180f820440f44c7")
    fixed(data, 0x444A44, "c00120c000")

    relocs = relative_relocations(data)
    edge(data, 0x1631E19, "ff15", 0x64E1C78)
    if relocs[0x64E1C78] != 0x16382C0:
        raise ValueError("long-option parser target changed")


def main():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected #115 SHA-256")
    check(data)
    for address, reason in [(0x92A8D9, "root stamp"), (0x1639DC3, "instruction")]:
        section = next(s for s in sections(data) if s["address"] <= address < s["address"] + s["size"])
        offset = section["offset"] + address - section["address"]
        altered = data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]
        try:
            check(altered)
        except ValueError as err:
            if reason not in str(err):
                raise
        else:
            raise ValueError(f"corruption accepted at {address:#x}")
    print("node #115 versions: root stamp, child label, 2 option dispatches, 2 corruption controls")


if __name__ == "__main__":
    main()
