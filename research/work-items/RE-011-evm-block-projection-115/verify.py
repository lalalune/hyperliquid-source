"""Verify the selected node #115 ordinary block selection and projection offline."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXTENTS = {
    0x1720370: 0x1721581,
    0x22d0ca0: 0x22d16ee,
    0x25383b0: 0x253847f,
    0x255bc60: 0x255bd35,
    0x25a4460: 0x25a4563,
    0x260aba0: 0x260adae,
    0x299e250: 0x299e40b,
    0x2a05f60: 0x2a06528,
    0x2a0b330: 0x2a0b969,
    0x2a0bf50: 0x2a0c2ce,
    0x2a23350: 0x2a238da,
    0x2a24880: 0x2a24bd8,
    0x2d02b00: 0x2d02bdd,
    0x2d02e80: 0x2d02f5d,
    0x2d04540: 0x2d04ff8,
    0x2d058b0: 0x2d062ec,
    0x2dd5580: 0x2dd566a,
    0x2dd6320: 0x2dd640a,
}
RELOCATIONS = {
    0x6450980: 0x2DD6320,
    0x64508C0: 0x2DD5580,
    0x6450B60: 0x2D04540,
    0x6450B80: 0x2D058B0,
    0x6445688: 0x2A24880,
    0x6445618: 0x2A23350,
    0x64E2258: 0x1720370,
}
DATA = {
    0x602424: b"eth_getBlockByHash",
    0x602436: b"eth_getBlockByNumber",
    0x601E53: b"transactions",
    0x459EB4: b"hash",
}


def expect_equal(actual, expected, label):
    if actual != expected:
        raise ValueError(f"{label}: actual={actual!r}, expected={expected!r}")


def verify_windows(read_bytes, expected):
    for address, value in expected.items():
        expect_equal(read_bytes(address, len(value)), value, f"bytes at {address:#x}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args()
    sys.path.insert(0, str(args.repo.resolve() / "tools"))
    from elf_index import sections
    from fde_extents import fde_extents
    from freeze_snapshot_115 import read_va

    artifact = args.repo / "artifacts/node/115/hl-node"
    blob = artifact.read_bytes()
    expect_equal(hashlib.sha256(blob).hexdigest(), DIGEST, "sha256")
    extents = {row["start"]: row["end"] for row in fde_extents(blob)[1]}
    for start, end in EXTENTS.items():
        expect_equal(extents.get(start), end, f"unwind extent at {start:#x}")

    rela = next(section for section in sections(blob) if section["name"] == ".rela.dyn")
    rela_bytes = blob[rela["offset"]:rela["offset"] + rela["size"]]
    slots = {
        at: value
        for at, kind, value in struct.iter_unpack("<QQq", rela_bytes)
        if kind == 8 and at in RELOCATIONS
    }
    expect_equal(slots, RELOCATIONS, "relative relocations")

    windows = {}
    for line in Path(__file__).with_name("windows.tsv").read_text().splitlines():
        address, encoded = line.split("\t")
        windows[int(address, 16)] = bytes.fromhex(encoded)
    expect_equal(len(windows), 44, "selected code window count")
    selected = windows | DATA

    def original(address, size):
        return read_va(blob, address, size)

    verify_windows(original, selected)

    # Verify the comparator rejects altered resolver, projection branch, serializer dispatch and output name after digest
    # validation, so a passed corruption check cannot be explained by SHA alone.
    for altered in (0x2A236B5, 0x1720713, 0x25A44D6, 0x601E53):
        def corrupted(address, size):
            observed = original(address, size)
            if address == altered:
                return bytes([observed[0] ^ 1]) + observed[1:]
            return observed

        try:
            verify_windows(corrupted, selected)
        except ValueError as error:
            if f"bytes at {altered:#x}" not in str(error):
                raise
        else:
            raise ValueError(f"corruption accepted at {altered:#x}")

    print(f"{DIGEST}  node #115")
    print(
        f"Verified {len(EXTENTS)} selected unwind extents, "
        f"{len(slots)} relocations, {len(windows)} code windows, "
        f"{len(DATA)} data windows and 4 comparator corruption controls."
    )


if __name__ == "__main__":
    main()
