"""Verify the selected node #115 transaction-by-hash miss dataflow offline."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXTENTS = {
    0x22D5BE0: 0x22D665D,
    0x260BF60: 0x260C196,
    0x2698760: 0x2698B16,
    0x2A05F60: 0x2A06528,
    0x2A0D810: 0x2A0DA50,
    0x2A267A0: 0x2A26D3C,
    0x2D02860: 0x2D0293D,
    0x2D0B590: 0x2D0BED1,
    0x2DD5900: 0x2DD59EA,
    0x2F1BCE0: 0x2F1BF50,
}
RELOCATIONS = {
    0x6450830: 0x2DD5900,
    0x6450B40: 0x2D0B590,
    0x64456C0: 0x2A267A0,
    0x64E2198: 0x2F1BCE0,
    0x64E6F60: 0x5D34E40,
}
DATA = {
    0x602506: b"eth_getTransactionByHash",
    0x4566E0: bytes([4]) + bytes(15),
    0x455730: bytes([3]) + bytes(15),
    0x5F2613: b"result",
    0x459F48: b"null",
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
    expect_equal(len(windows), 33, "selected code window count")
    selected = windows | DATA

    def original(address, size):
        return read_va(blob, address, size)

    verify_windows(original, selected)

    # Verify the comparator rejects altered branch and output data after digest
    # validation, so a passed corruption check cannot be explained by SHA alone.
    for altered in (0x2A26AD5, 0x260C108, 0x459F48):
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
        f"{len(DATA)} data windows and 3 comparator corruption controls."
    )


if __name__ == "__main__":
    main()
