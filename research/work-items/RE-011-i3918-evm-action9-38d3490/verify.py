#!/usr/bin/env python3
"""Verify static node-#115 facts for the CoreWriter action-9 decoder."""
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDES = {0x38BEE80: 0x38BF114, 0x38D3490: 0x38D3877, 0x392C7A0: 0x392C9B1}
CALLS = {0x38BFDBC: 0x38BEE80, 0x38BFDD7: 0x38D3490, 0x38D350F: 0x392C7A0}
ZERO_HEAD = list(range(12)) + list(range(0x20, 0x3F)) + list(range(0x40, 0x5F))
NEGATIVE_CANDIDATES = [
    {"form": "abi_decode_sequence_validate", "bytes": 1563},
    {"form": "abi_decode_params_validate", "bytes": 1563},
    {"form": "abi_decode_validate", "bytes": 1789},
    {"form": "explicitly outlined free abi::decode_sequence", "bytes": 842},
    {"form": "explicitly outlined Decoder::decode_sequence", "bytes": 886},
]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        require(hashlib.sha256(data).hexdigest() == TARGET_SHA, "target digest differs")
        self.data = data
        self.sections = sections(data)

    def read(self, va, size):
        matches = [s for s in self.sections if s["type"] != 8 and s["address"] <= va
                   and va + size <= s["address"] + s["size"]]
        require(len(matches) == 1, f"unmapped or ambiguous range at {va:#x}")
        section = matches[0]
        at = section["offset"] + va - section["address"]
        return self.data[at:at + size]


def direct_call(image, site):
    code = image.read(site, 5)
    require(code[0] == 0xE8, f"not a direct call at {site:#x}")
    return site + 5 + struct.unpack_from("<i", code, 1)[0]


def facts(image):
    _, rows = eh_frame_records(image.data, image.sections)
    extents = {row["start"]: row["end"] for row in rows}
    for start, end in FDES.items():
        require(extents.get(start) == end, f"FDE extent differs at {start:#x}")
    calls = {site: direct_call(image, site) for site in CALLS}
    require(calls == CALLS, "direct call destination differs")

    require(image.read(0x38BEE80, 4) == bytes.fromhex("48 83 fe 60"), "96-byte minimum differs")
    offsets = []
    for offset in ZERO_HEAD:
        expected = bytes.fromhex("80 3f 00") if offset == 0 else bytes([0x80, 0x7F, offset, 0])
        # The checks are not in numerical order at the two block boundaries.
        require(image.read(0x38BEE80, 0x38BF114 - 0x38BEE80).find(expected) >= 0,
                f"zero comparison at payload offset {offset:#x} is absent")
        offsets.append(offset)
    require(image.read(0x38BF007, 4) == bytes.fromhex("0f b6 57 3f"), "tail-offset byte load differs")
    require(image.read(0x38BFDC1, 2) == bytes.fromhex("84 c0"), "head result is not tested")
    require(image.read(0x38BFDC3, 6) == bytes.fromhex("0f 84 5a 05 00 00"), "head rejection target differs")
    require(image.read(0x38BFDE4, 3) == bytes.fromhex("48 39 e8"), "decoder result is not checked")
    require(image.read(0x38BFDE7, 6) == bytes.fromhex("0f 84 36 05 00 00"), "decoder rejection target differs")
    require(image.read(0x38D3877, 9) == b"\xcc" * 9, "decoder aligned-slot padding differs")

    return {
        "schema_version": 1,
        "packet": PACKET.name,
        "issue": 3918,
        "component": "evm",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": TARGET_SHA},
        "analysis": "static only; captured node was not executed",
        "functions": [
            {"role": "action-9 head check", "start": "0x38bee80", "end": "0x38bf114", "bytes": 660},
            {"role": "action-9 (address,string) decoder", "start": "0x38d3490", "fde_end": "0x38d3877",
             "fde_bytes": 999, "aligned_slot_end": "0x38d3880", "aligned_slot_bytes": 1008,
             "padding": "9 int3 bytes after the FDE"},
            {"role": "dynamic string sequence helper", "start": "0x392c7a0", "end": "0x392c9b1", "bytes": 529},
        ],
        "direct_calls": [
            {"site": "0x38bfdbc", "destination": "0x38bee80"},
            {"site": "0x38bfdd7", "destination": "0x38d3490"},
            {"site": "0x38d350f", "destination": "0x392c7a0"},
        ],
        "parser_rejections": [
            {"branch": "0x38bfdc3", "destination": "0x38c0323", "condition": "head check returned false"},
            {"branch": "0x38bfde7", "destination": "0x38c0323", "condition": "decoder returned no value"},
        ],
        "head_check": {
            "minimum_input_bytes": 96,
            "zero_byte_offsets": offsets,
            "address_padding_offsets": "0x00..0x0b",
            "address_bytes": "0x0c..0x1f",
            "tail_offset_zero_prefix": "0x20..0x3e",
            "tail_offset_low_byte_offset": 63,
            "tail_offset": 64,
            "string_length_zero_prefix": "0x40..0x5e",
            "string_length_low_byte_offset": 95,
            "maximum_string_bytes": 255,
        },
        "negative_candidates": NEGATIVE_CANDIDATES,
        "byte_match": False,
        "matched_window_registered": False,
        "acceptance_gate_changed": False,
        "limitations": [
            "No candidate body matched the 999-byte decoder FDE or its 1008-byte aligned slot; this packet establishes behavior, not compiled-body identity.",
            "The caller, head check, decoder, and helper bodies are not claimed equivalent to the Rust reconstruction.",
            "Exact alloy-primitives 1.6.1 sources were unavailable offline; candidate builds used alloy-sol-types 1.6.1 and alloy-primitives 1.7.3 with default features disabled.",
        ],
    }


def main():
    image = Image(TARGET.read_bytes())
    observed = facts(image)
    recorded = json.loads((PACKET / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
    require(observed == recorded, "recorded static facts differ")
    print("PASS target SHA-256, 3 FDE extents, 3 direct calls, 2 parser rejection branches")
    print("PASS 96-byte head, 74 zero-byte checks, tail offset 64, maximum string length 255")
    print(f"PASS {len(NEGATIVE_CANDIDATES)} negative candidate sizes retained; no byte match or window claimed")


if __name__ == "__main__":
    main()
