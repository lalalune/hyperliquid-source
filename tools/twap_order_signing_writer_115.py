#!/usr/bin/env python3
"""Statically verify the node #115 TWAP-order signing writer field trace."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032


class EvidenceError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if type(condition) is not bool:
        raise EvidenceError('require condition must be exact bool')
    if type(message) is not str:
        raise EvidenceError('require message must be exact str')
    if not message:
        raise EvidenceError('require message must be exact str')
    try:
        message.encode('utf-8')
    except UnicodeEncodeError:
        raise EvidenceError('require message must be exact str')
    if not condition:
        raise EvidenceError(message)


def verify(data: bytes, check_identity: bool = True) -> dict:
    # Exact shapes only, as require() already enforces for its own
    # arguments: a falsy non-bool (0, None, "") must not silently
    # skip the digest identity check, a truthy spelling ("false")
    # must not enable it by accident, and a bytes subclass or
    # bytearray is not the exact target image bytes read.
    require(type(data) is bytes, "data must be exact bytes")
    require(type(check_identity) is bool,
            "check_identity must be exact bool")
    require(len(data) == TARGET_SIZE, "target size")
    digest = hashlib.sha256(data).hexdigest()
    if check_identity:
        require(digest == TARGET_SHA256, "target SHA-256")

    sec = sections(data)

    def read(va: int, size: int) -> bytes:
        matches = [s for s in sec if s["type"] != 8 and s["address"] <= va
                   and va + size <= s["address"] + s["size"]]
        require(len(matches) == 1, f"unique file mapping at {va:#x}")
        s = matches[0]
        off = s["offset"] + va - s["address"]
        return data[off:off + size]

    def direct_call(site: int, target: int) -> None:
        insn = read(site, 5)
        require(insn[0] == 0xE8, f"direct call opcode at {site:#x}")
        got = site + 5 + struct.unpack("<i", insn[1:])[0]
        require(got == target, f"call target at {site:#x}: {got:#x}")

    def rip_lea_refs(start: int, end: int) -> list[int]:
        body = read(start, end - start)
        refs = []
        for i in range(len(body) - 7):
            if (body[i:i + 2] == b"\x48\x8d"
                    and body[i + 2] & 0xC7 == 0x05):
                site = start + i
                refs.append(site + 7 + struct.unpack("<i", body[i + 3:i + 7])[0])
        return refs

    _, fdes = eh_frame_records(data, sec)
    expected = {
        0x36AA9A0: 0x36AADE6,
        0x36B1600: 0x36B3F7D,
        0x3C20F20: 0x3C213BB,
        0x3C213C0: 0x3C2198E,
        0x3C4B7F0: 0x3C4BAE2,
        0x3C4BAF0: 0x3C4BD54,
    }
    found = {}
    for start, end in expected.items():
        rows = [r for r in fdes if r["start"] == start and r["end"] == end]
        require(len(rows) == 1, f"exact FDE {start:#x}..{end:#x}")
        found[hex(start)] = {
            "end": hex(end),
            "body_sha256": hashlib.sha256(read(start, end - start)).hexdigest(),
        }

    # Re-establish the selected signing route locally: serializer -> action
    # dispatcher -> tag 0xaa jump-table arm -> distinct writer.
    direct_call(0x36AA9F6, 0x36B1600)
    require(read(0x36B1608, 6) == bytes.fromhex("482d86000000"),
            "action tag base")
    require(read(0x36B161A, 7) == bytes.fromhex("488d053b890efd"),
            "jump-table base load")
    table_base = 0x36B1621 + struct.unpack("<i", read(0x36B161D, 4))[0]
    require(table_base == 0x799F5C, "jump-table base")
    index = 0xAA - 0x86
    entry = table_base + index * 4
    arm = table_base + struct.unpack("<i", read(entry, 4))[0]
    require(entry == 0x799FEC and arm == 0x36B1EAF,
            "tag 0xaa table entry")
    direct_call(0x36B1F14, 0x3C20F20)
    action_labels = {
        0x79D5A6: b"Action",
        0x79D71E: b"TwapOrder",
        0x45A144: b"type",
        0x79C892: b"twapOrder",
    }
    for va, value in action_labels.items():
        require(read(va, len(value)) == value, f"action label at {va:#x}")

    # Both writer copies read the same six action fields from the same offsets.
    writer_loads = {
        0x3C20FB0: "458b6648",       # u32 at action +0x48
        0x3C20FB4: "450fb66e4c",     # byte at +0x4c
        0x3C20FB9: "410fb6464d",     # byte at +0x4d
        0x3C20FC2: "498b7638498b4640",  # u64 quantity / u64 m at +0x38/+0x40
        0x3C20FCF: "410fb6464e",     # byte at +0x4e
        0x3C20FC6: "498b4640",       # qword at action +0x40, later encoded as `m`
        0x3C21473: "458b6e48410fb65e4c410fb6464d",
        0x3C21485: "498b7638498b46404889442450410fb6464e",
    }
    # Check each independent instruction anchor. The shared +0x40 load also
    # appears in the longer input-descriptor anchor above.
    for va, raw in writer_loads.items():
        require(read(va, len(bytes.fromhex(raw))) == bytes.fromhex(raw),
                f"field-load anchor {va:#x}")

    # `twapOrder` signing writer uses map/array helper routes. These exact direct
    # edges identify the selected header, scalar/string encoders, and the
    # separate details writer; they do not claim the callees' full semantics.
    calls = {
        0x3C20F69: 0x471B870,
        0x3C20F9C: 0x41C6110,
        0x3C20FDD: 0x41C57F0,
        0x3C20FF6: 0x3D4F6D0,
        0x3C2101F: 0x3D50270,
        0x3C21049: 0x41C6110,
        0x3C21063: 0x3D517E0,
        0x3C2108D: 0x41C6110,
        0x3C21105: 0x41C6110,
        0x3C2111D: 0x41C6110,
        0x3C21142: 0x41C6110,
        0x3C2115E: 0x4199640,
        0x3C2118B: 0x41C6110,
        0x3C211A3: 0x3D517E0,
        0x3C211CD: 0x3D34470,
        0x3C21277: 0x3C4B7F0,
        0x3C2140A: 0x471B960,
        0x3C214A0: 0x41C57F0,
        0x3C21549: 0x3D51450,
        0x3C215AE: 0x3D52310,
        0x3C215E2: 0x41C6610,
        0x3C215FD: 0x41C6610,
        0x3C21644: 0x4199740,
        0x3C21692: 0x3D51450,
        0x3C216AF: 0x3D34930,
        0x3C21783: 0x3C4BAF0,
    }
    for site, target in calls.items():
        direct_call(site, target)

    labels = {
        0x45A110: b"twap",
        0x7B9B35: b"a",
        0x7B9B3B: b"b",
        0x7B9B41: b"s",
        0x7B9B44: b"r",
        0x7B9B4F: b"m",
        0x7B9B60: b"t",
        0x7BA238: b"details",
    }
    for va, value in labels.items():
        require(read(va, len(value)) == value, f"field label at {va:#x}")

    # The map keys are loaded in this order in the signing writer. The separate
    # action-wire copy uses the same keys; its key writes are partly inline.
    writer_refs = rip_lea_refs(0x3C20F20, 0x3C213BB)
    expected_order = [0x7B9B35, 0x7B9B3B, 0x7B9B41, 0x7B9B44,
                      0x7B9B4F, 0x7B9B60, 0x7BA238]
    filtered = [v for v in writer_refs if v in set(expected_order)]
    require(filtered == expected_order, f"map field key order: {filtered!r}")

    require(read(0x3C20F20, 8) == bytes.fromhex("5541574156415541"),
            "signing writer prologue")
    require(read(0x3C213C0, 8) == bytes.fromhex("5541574156415541"),
            "action-wire writer prologue")

    return {
        "target_sha256": digest,
        "target_size": len(data),
        "fdes": found,
        "signing_route": {"serializer": "0x36aa9a0", "dispatcher": "0x36b1600",
                          "tag": "0xaa", "table_index": index,
                          "arm": hex(arm), "writer": "0x3c20f20"},
        "signing_writer": hex(0x3C20F20),
        "action_wire_writer": hex(0x3C213C0),
        "field_offsets": {"s_quantity_u64": "0x38", "m": "0x40",
                          "a": "0x48", "b": "0x4c", "r": "0x4d",
                          "t": "0x4e"},
        "signing_writer_map_key_order": ["a", "b", "s", "r", "m", "t", "details"],
        "details_calls": {"signing": "0x3c4b7f0", "action_wire": "0x3c4baf0"},
        "claim_limit": "static verifier checks field loads, labels, call edges and FDE identities; companion offline interpreter covers three synthetic details-absent vectors only, not present details, runtime reachability or whole-component equivalence",
    }


def self_test(data: bytes) -> dict:
    verify(data)
    mutations = [(0x3C20FB0, 0), (0x3C20F69, 0), (0x7B9B35, 0),
                 (0x3C21473, 0), (0x3C21783, 0), (0x799FEC, 0),
                 (0x36B1F14, 0)]
    all_sections = sections(data)
    for va, byte_index in mutations:
        changed = bytearray(data)
        sec = next(s for s in all_sections if s["type"] != 8
                   and s["address"] <= va < s["address"] + s["size"])
        changed[sec["offset"] + va - sec["address"] + byte_index] ^= 1
        try:
            verify(bytes(changed), check_identity=False)
        except EvidenceError:
            continue
        raise EvidenceError(f"mutation accepted at {va:#x}")
    return {"positive": 1, "mutations_rejected": len(mutations)}


def main(argv=None) -> None:
    if argv is not None and (type(argv) not in (list, tuple) or any(type(arg) is not str or not arg for arg in argv)):
        raise EvidenceError("main requires an exact argv list of strings")
    if argv is not None:
        try:
            for arg in argv:
                arg.encode("utf-8")
        except UnicodeEncodeError:
            raise EvidenceError("main requires an exact argv list of strings")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    data = args.target.read_bytes()
    print(json.dumps(self_test(data) if args.self_test else verify(data),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
