"""Verify the selected node #115 populated transaction receipt selection offline."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXTENTS = {
    0x16c1830: 0x16c33e5,
    0x171f7e0: 0x171fb30,
    0x22d2a90: 0x22d3497,
    0x2316480: 0x23164ea,
    0x260a740: 0x260a981,
    0x299db20: 0x299def3,
    0x2a05f60: 0x2a06528,
    0x2a191e0: 0x2a195a7,
    0x2a26d40: 0x2a28300,
    0x2d026a0: 0x2d0277d,
    0x2d09990: 0x2d0a2d1,
    0x2dd52b0: 0x2dd539a,
}
RELOCATIONS = {
    0x64507D0: 0x2DD52B0,
    0x6450AE0: 0x2D09990,
    0x64456F8: 0x2A26D40,
    0x64E2198: 0x2F1BCE0,
    0x64E2248: 0x171F7E0,
}
DATA = {
    0x43F131: b" BlockReader::block",
    0x602535: b"eth_getTransactionReceipt",
    0x5F2613: b"result",
    0x601D47: b"transactionHash",
    0x451910: b"transactionIndex",
    0x601D56: b"blockHash",
    0x601D5F: b"blockNumber",
    0x601D6A: b"gasUsed",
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
    expect_equal(len(windows), 38, "selected code window count")
    selected = windows | DATA

    def original(address, size):
        return read_va(blob, address, size)

    verify_windows(original, selected)

    # Verify the comparator rejects altered selection, arithmetic, and output data after digest
    # validation, so a passed corruption check cannot be explained by SHA alone.
    for altered in (0x2A279C6, 0x171F931, 0x451910):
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
