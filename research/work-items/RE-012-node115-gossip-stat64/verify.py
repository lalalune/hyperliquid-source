#!/usr/bin/env python3
"""Verify the stat64-to-gossip timestamp join using pinned node #115 bytes."""
import hashlib
import json
import struct
from pathlib import Path

from elf_index import unwind_index
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE = {
    0x5C9C810: (0x5C9CA28, "6ce20119c3543cdfeae06be3764719ec70f24c7d0ef15dc381c455f2c39f47cd"),
    0x15027D0: (0x15028E1, "1311182c4378a093d4c47706484bd711345066cfa22734437dd94c52de88f8bd"),
}
PINS = {
    # Metadata entry: tag-3-only fallback, stat64 call, -1 error branch,
    # 144-byte raw-struct copy to metadata output +0x20, success tag 0.
    0x5C9C94D: "83bd30ffffff03",
    0x5C9C954: "0f8591000000",
    0x5C9C99E: "ff15d4ff8400",
    0x5C9C9A4: "83f8ff",
    0x5C9C9A7: "7459",
    0x5C9C9A9: "488d7b20",
    0x5C9C9AD: "488db530ffffff",
    0x5C9C9B4: "ba90000000",
    0x5C9C9B9: "ff15492b8400",
    0x5C9C9BF: "48c70300000000",
    # Producer: tag 2 is rejected; metadata +0x78/+0x80 feed sec/nsec.
    0x15027E4: "ff1546e1fd04",
    0x15027DF: "488d7c2420",
    0x15027EA: "837c242002",
    0x15027EF: "0f8497000000",
    0x15027F5: "488b8424a0000000",
    0x15027FD: "483d00ca9a3b",
    0x1502809: "488b8c2498000000",
}


def verify() -> None:
    blob = TARGET.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    sections, header = unwind_index(blob)
    _, records = eh_frame_records(blob, sections)
    indexed = {(r["start"], r["fde"]) for r in header}

    def read(address: int, size: int) -> bytes:
        section = next(s for s in sections if s["address"] <= address and address + size <= s["address"] + s["size"])
        offset = section["offset"] + address - section["address"]
        return blob[offset:offset + size]

    for start, (end, digest) in FDE.items():
        assert any(r["start"] == start and r["end"] == end and (start, r["fde"]) in indexed for r in records), hex(start)
        assert hashlib.sha256(read(start, end - start)).hexdigest() == digest, hex(start)

    spans = {address: read(address, len(bytes.fromhex(raw))) for address, raw in PINS.items()}
    expected = {address: bytes.fromhex(raw) for address, raw in PINS.items()}
    assert spans == expected

    def rel_target(address: int) -> int:
        instruction = spans[address]
        return address + len(instruction) + struct.unpack_from("<i", instruction, len(instruction) - 4)[0]

    assert rel_target(0x5C9C99E) == 0x64EC978  # imported stat64 slot
    assert rel_target(0x15027E4) == 0x64E0930  # metadata call slot

    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    relocs = {}
    for address, info, addend in struct.iter_unpack("<QQq", blob[rela["offset"]:rela["offset"] + rela["size"]]):
        relocs[address] = (info >> 32, info & 0xFFFFFFFF, addend)
    assert relocs[0x64E0930] == (0, 8, 0x5C9C810)
    # Cross-check the previous metadata packet's retained import identity.
    imports = json.loads((ROOT / "research/work-items/RE-012-metadata-fallback-115/records.json").read_text())["imports"]
    stat64 = next(x for x in imports if x["name"] == "stat64")
    assert (int(stat64["slot"], 16), stat64["symbol_index"], stat64["weak"]) == (0x64EC978, 191, False)
    assert relocs[0x64EC978] == (191, 6, 0)  # GLOB_DAT

    # The existing metadata packet authenticates a 0x90-byte legacy payload at
    # output+0x20; the producer's pinned loads read +0x98/+0xa0 on its stack,
    # equivalent to metadata result +0x78/+0x80 after its +0x20 placement.
    projection = json.loads((ROOT / "research/work-items/RE-012-metadata-fallback-115/projection.json").read_text())
    assert projection["legacy_success"]["payload"] == "rawstat64 144 bytes copied tooutput+0x20"
    assert projection["legacy_success"]["tag0"] == "output0..8"
    assert (0x58 + 0x20, 0x60 + 0x20) == (0x78, 0x80)
    print(f"{len(FDE)} indexed FDEs, {len(PINS)} exact instruction spans, 2 call targets, ABI/result-offset join, relocation identity: OK")


if __name__ == "__main__":
    verify()
