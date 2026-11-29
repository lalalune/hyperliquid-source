#!/usr/bin/env python3
"""Census two static call encodings to the node115 gossip reload entry."""
import hashlib
import json
import struct
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elf_index import unwind_index
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SLOT = 0x64E7318
ENTRY = 0x5A628D0
FDE = {
    0x2ACCEE0: (0x2AD0DB0, "73de7d70235eee244bbfc1b605d48e680c3753eda7399dbe284ae2a2420a8847"),
    0x2AD0DB0: (0x2AD4DB7, "efa7a22d973e50959dd1c0eb347fb907e9e488aa73801c5b6ec965504c5bb45f"),
    0x5A628D0: (0x5A630F2, "7ee3fff5e3a94a4e82d5d2da9234ad2592ed6435c73cbd0b2d56450eec6d5b90"),
}
CALLS = (0x2ACD967, 0x2AD1880)


def verify(blob: bytes | None = None) -> dict:
    blob = TARGET.read_bytes() if blob is None else blob
    assert hashlib.sha256(blob).hexdigest() == SHA
    sections, header = unwind_index(blob)
    _, records = eh_frame_records(blob, sections)
    indexed = {(row["start"], row["fde"]) for row in header}

    def section(name: str) -> dict:
        matches = [row for row in sections if row["name"] == name]
        assert len(matches) == 1
        return matches[0]

    def read(address: int, size: int) -> bytes:
        row = next(s for s in sections if s["address"] <= address and address + size <= s["address"] + s["size"])
        offset = row["offset"] + address - row["address"]
        return blob[offset:offset + size]

    instruction_starts = set()
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, (end, digest) in FDE.items():
        assert any(r["start"] == start and r["end"] == end and (start, r["fde"]) in indexed for r in records), hex(start)
        body = read(start, end - start)
        assert hashlib.sha256(body).hexdigest() == digest, hex(start)
        decoded = list(decoder.disasm(body, start))
        assert sum(row.size for row in decoded) == len(body)
        instruction_starts.update(row.address for row in decoded)

    text_row = section(".text")
    text = blob[text_row["offset"]:text_row["offset"] + text_row["size"]]
    base = text_row["address"]

    def scan(pattern: bytes, disp_offset: int, size: int, destination: int) -> tuple[int, ...]:
        found = []
        cursor = 0
        while True:
            cursor = text.find(pattern, cursor)
            if cursor < 0:
                break
            if cursor + size <= len(text):
                target = base + cursor + size + struct.unpack_from("<i", text, cursor + disp_offset)[0]
                if target == destination:
                    found.append(base + cursor)
            cursor += 1
        return tuple(found)

    direct = scan(b"\xe8", 1, 5, ENTRY)
    through_slot = scan(b"\xff\x15", 2, 6, SLOT)
    assert direct == ()
    assert through_slot == CALLS
    assert all(address in instruction_starts for address in CALLS)
    assert tuple(read(address, 6) for address in CALLS) == (bytes.fromhex("ff15ab99a103"), bytes.fromhex("ff15925aa103"))

    rela = section(".rela.dyn")
    relocs = [
        (address, info, addend)
        for address, info, addend in struct.iter_unpack("<QQq", blob[rela["offset"]:rela["offset"] + rela["size"]])
        if addend == ENTRY
    ]
    assert relocs == [(SLOT, 8, ENTRY)]
    result = {"direct_calls": direct, "slot_calls": through_slot, "entry_relocations": tuple((a, i, d) for a, i, d in relocs)}
    expected_record = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA},
        "entry": hex(ENTRY),
        "slot": hex(SLOT),
        "census": {
            "direct_e8_rel32_calls_to_entry": [],
            "ff15_rip_relative_calls_to_slot": [hex(address) for address in CALLS],
        },
        "relocation": {"address": hex(SLOT), "type": "R_X86_64_RELATIVE", "addend": hex(ENTRY)},
    }
    assert json.loads((Path(__file__).resolve().parent / "records.json").read_text()) == expected_record
    return result


if __name__ == "__main__":
    result = verify()
    print(f"direct E8 calls to {ENTRY:#x}: {len(result['direct_calls'])}")
    print(f"FF 15 calls through slot {SLOT:#x}: {', '.join(hex(x) for x in result['slot_calls'])}")
    print(f"R_X86_64_RELATIVE entry slot: {SLOT:#x} -> {ENTRY:#x}")
