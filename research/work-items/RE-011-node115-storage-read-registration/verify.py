#!/usr/bin/env python3
"""Verify the bounded node #115 eth_getStorageAt registration handoff."""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys_path = str(ROOT / "tools")
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)
from elf_index import sections
from fde_extents import eh_frame_records

RECORDS = json.loads((PACKET / "records.json").read_text())


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def secmap(data: bytes) -> dict[str, dict]:
    out = {}
    for s in sections(data):
        if s["name"] in out:
            raise ValueError(f"duplicate ELF section {s['name']}")
        out[s["name"]] = s
    return out


def va_bytes(data: bytes, sm: dict[str, dict], va: int, size: int) -> bytes:
    found = []
    for s in sm.values():
        if s["type"] != 8 and s["address"] <= va and va + size <= s["address"] + s["size"]:
            found.append(data[s["offset"] + va - s["address"]:s["offset"] + va - s["address"] + size])
    require(len(found) == 1, f"VA {va:#x} has {len(found)} file mappings")
    return found[0]


def rel_relative_targets(data: bytes, sm: dict[str, dict]) -> dict[int, int]:
    sec = sm[".rela.dyn"]
    require(sec["size"] % 24 == 0, "malformed .rela.dyn size")
    out = {}
    for off in range(sec["offset"], sec["offset"] + sec["size"], 24):
        place, info, addend = struct.unpack_from("<QQq", data, off)
        if (info & 0xffffffff) == 8:
            require(place not in out, f"duplicate RELATIVE slot {place:#x}")
            out[place] = addend
    return out


def call_rel32(data: bytes, sm: dict[str, dict], va: int) -> int:
    b = va_bytes(data, sm, va, 5)
    require(b[0] == 0xe8, f"expected rel32 call at {va:#x}")
    return va + 5 + struct.unpack("<i", b[1:])[0]


def verify(data: bytes | None = None, self_test: bool = False, authenticate: bool = True) -> dict:
    if data is None:
        data = (ROOT / RECORDS["target"]["path"]).read_bytes()
    target = RECORDS["target"]
    require(len(data) == target["size"], "target size mismatch")
    if authenticate:
        require(hashlib.sha256(data).hexdigest() == target["sha256"], "target SHA-256 mismatch")
    section_rows = sections(data)
    sm = secmap(data)
    text = sm[".text"]
    fdes = {f["start"]: f["end"] for f in eh_frame_records(data, section_rows)[1]}
    for f in RECORDS["functions"]:
        start, end = int(f["start"], 16), int(f["end"], 16)
        require(fdes.get(start) == end, f"{f['role']} FDE mismatch")
        require(text["address"] <= start < end <= text["address"] + text["size"], f"{f['role']} outside .text")

    for site in RECORDS["sites"]:
        va = int(site["va"], 16)
        raw = va_bytes(data, sm, va, len(bytes.fromhex(site["bytes_hex"])))
        require(raw == bytes.fromhex(site["bytes_hex"]), f"instruction witness mismatch: {site['role']}")
    literal = RECORDS["sites"][0]
    literal_va = int(literal["va"], 16)
    require(va_bytes(data, sm, literal_va, len(bytes.fromhex(literal["bytes_hex"]))) == bytes.fromhex(literal["bytes_hex"]), "method literal mismatch")
    builder = RECORDS["sites"][1]
    bva = int(builder["va"], 16)
    rip_disp = struct.unpack("<i", va_bytes(data, sm, bva + 3, 4))[0]
    require(bva + 7 + rip_disp == int(builder["rip_target"], 16), "method-name RIP target mismatch")
    require(call_rel32(data, sm, bva + 20) == int(builder["call_target"], 16), "builder call target mismatch")
    constructor = RECORDS["sites"][2]
    cva = int(constructor["va"], 16)
    cdisp = struct.unpack("<i", va_bytes(data, sm, cva + 3, 4))[0]
    require(cva + 7 + cdisp == int(constructor["descriptor_va"], 16), "descriptor address mismatch")
    handoff_call_va = cva + 38
    handoff_insn = va_bytes(data, sm, handoff_call_va, 6)
    require(handoff_insn[:2] == b"\xff\x15", "expected RIP-relative indirect call")
    handoff_slot = handoff_call_va + 6 + struct.unpack("<i", handoff_insn[2:])[0]
    require(handoff_slot == int(constructor["handoff_slot"], 16), "registration handoff slot mismatch")

    rels = rel_relative_targets(data, sm)
    for r in RECORDS["relative_relocations"]:
        slot, target_va = int(r["slot"], 16), int(r["target"], 16)
        require(rels.get(slot) == target_va, f"RELATIVE target mismatch at {slot:#x}")
    desc = RECORDS["descriptor"]
    require(va_bytes(data, sm, int(desc["va"], 16), desc["size"]) == bytes.fromhex(desc["hex"]), "descriptor bytes mismatch")

    rejected = 0
    if self_test:
        probes = []
        raw = bytearray(data)
        text_off = text["offset"] + bva + 20 - text["address"]
        raw[text_off + 1] ^= 1
        probes.append((bytes(raw), "instruction witness mismatch: builder passes method name"))
        raw = bytearray(data)
        slot = int(RECORDS["relative_relocations"][0]["slot"], 16)
        slot_off = sm[".rela.dyn"]["offset"]
        for pos in range(slot_off, slot_off + sm[".rela.dyn"]["size"], 24):
            if struct.unpack_from("<Q", raw, pos)[0] == slot:
                raw[pos + 16] ^= 1
                break
        probes.append((bytes(raw), f"RELATIVE target mismatch at {slot:#x}"))
        raw = bytearray(data)
        lit_off = sm[".rodata"]["offset"] + literal_va - sm[".rodata"]["address"]
        raw[lit_off] ^= 1
        probes.append((bytes(raw), "instruction witness mismatch: method literal address"))
        for probe, expected in probes:
            try:
                verify(probe, False, authenticate=False)
            except ValueError as exc:
                require(expected in str(exc), f"unexpected corruption rejection: {exc}")
                rejected += 1
            else:
                raise ValueError(f"corruption control accepted: {expected}")
    return {"target_sha256": target["sha256"], "authenticated_fdes": len(RECORDS["functions"]),
            "relative_relocations": len(RECORDS["relative_relocations"]), "method": literal["text"],
            "method_callback": "0x2d018b0", "registration_handoff": "0x2f1bce0",
            "negative_controls_rejected": rejected}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    print(json.dumps(verify(self_test=args.self_test), indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
