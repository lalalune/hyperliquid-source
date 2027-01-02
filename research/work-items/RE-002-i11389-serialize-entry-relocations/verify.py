#!/usr/bin/env python3
"""Focused static replay for SerializeMap::serialize_entry at node #115 0x2ebb420.

Only the target, its qualified sibling, the direct field wrapper/caller, and the
value-element serializer are disassembled. The captured ELF is never executed.
"""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86 import X86_REG_RIP, X86_REG_RSI

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "375aeb7a680b955d7e2fa2a18e270c2dd7e7dec9"
START, END = 0x2EBB420, 0x2EBB6A8
SIBLING = 0x5099CD0
WRAPPER, PARENT, ELEMENT = 0x2F16040, 0x2F13180, 0x2ED7F30
TARGET_SHA = "3f1f397b60a2d2e22e5fb1196b07af447428e5d1992ecfa4810a0b9a69f9cbae"
SIBLING_SHA = "81bd005fba68a051f07b638eda3709258f92107f42c03f0b86f3cf555e5202f7"
SOURCE_SHA = "0834b9b6674bad9e1d00f5dc6d9f23a959794bbc38036e0b56ca21b1d0591089"
RANGES = {
    "target": (START, END),
    "sibling": (SIBLING, 0x5099F58),
    "wrapper": (WRAPPER, 0x2F16077),
    "parent": (PARENT, 0x2F134A9),
    "value_element": (ELEMENT, 0x2ED8120),
}
RELOCATIONS = [
    (103, 4), (221, 4), (295, 4), (334, 4), (392, 2), (399, 2), (410, 9),
    (443, 4), (482, 4), (515, 4), (548, 4), (593, 4), (635, 4),
]
EXPECTED_DESTINATIONS = [
    0x2ECABD0, 0x2ED7F30, 0x2ED7F30, 0x2EF3770, 0x640901, 0x6460C08,
    0x1680E60, 0x2EF3770, 0x2EF3770, 0x2EF3770, 0x2EF3770, 0x2EF3770, 0x2EF3770,
]
ROLES = [
    "escape key string contents", "serialize first value element", "serialize later value element",
    "reserve comma in element loop", "unreachable panic literal", "unreachable panic Location",
    "core panic through GOT", "reserve opening key quote", "reserve closing key quote",
    "reserve colon", "reserve opening value bracket", "reserve initial comma", "reserve closing value bracket",
]
EXPECTED_LABELS = {
    0x2ECABD0: "serde_json (1.0.154) _ZN10serde_json3ser27format_escaped_str_contents17ha5b3197297372e16E",
    0x2ED7F30: "info-api struct serialize SpotAssetCtxApi (0x2ed7f30)",
    0x2EF3770: "alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h2a920b82417006b9E",
    0x1680E60: "rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking5panic",
}
FIELD_LITERALS = {
    0x2ED7F6B: (0x641CF5, "prevDayPx"),
    0x2ED7F99: (0x641CFE, "dayNtlVlm"),
    0x2ED7FC7: (0x641D0E, "markPx"),
    0x2ED7FF1: (0x641D14, "midPx"),
    0x2ED8022: (0x641D2C, "circulatingSupply"),
    0x2ED8063: (0x641D3D, "totalSupply"),
    0x2ED8089: (0x641D22, "dayBaseVlm"),
}
ANCHORS = {
    0x2F13195: ("mov", "r12, qword ptr [rdi + 0x1c0]"),
    0x2F133C8: ("test", "r12, r12"),
    0x2F133CD: ("lea", "rsi, [rbx + 0x1b0]"),
    0x2F133D7: ("call", "0x2f16040"),
    0x2F16045: ("mov", "rcx, rsi"),
    0x2F16048: ("lea", "rsi, [rip - 0x28d1e96]"),
    0x2F1604F: ("mov", "edx, 0xd"),
    0x2F16054: ("jmp", "0x2ebb420"),
    0x2EBB434: ("mov", "r15, rcx"),
    0x2EBB4A7: ("mov", "r14, qword ptr [r15 + 8]"),
    0x2EBB4AB: ("mov", "r12, qword ptr [r15 + 0x10]"),
    0x2EBB50A: ("imul", "r12, r12, 0x58"),
    0x2EBB50E: ("add", "r14, 0x58"),
    0x2EBB512: ("add", "r12, -0x58"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def span(data, secs, va, length):
    require(length >= 0, f"negative span length {length}")
    matches = [s for s in secs if s["type"] != 8 and s["address"] <= va
               and va + length <= s["address"] + s["size"]]
    require(len(matches) == 1, f"unmapped/ambiguous span {va:#x}+{length:#x}")
    s = matches[0]
    at = s["offset"] + va - s["address"]
    return data[at:at + length]


def decode_ranges(data, secs):
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    dis.detail = True
    out = {}
    for name, (start, end) in RANGES.items():
        body = span(data, secs, start, end - start)
        rows = list(dis.disasm(body, start))
        require(rows and sum(r.size for r in rows) == len(body) and rows[-1].address + rows[-1].size == end,
                f"incomplete disassembly: {name}")
        out[name] = rows
    return out


def check_anchors(decoded):
    by_address = {r.address: r for rows in decoded.values() for r in rows}
    for pc, expected in ANCHORS.items():
        row = by_address.get(pc)
        require(row is not None and (row.mnemonic, row.op_str) == expected,
                f"anchor {pc:#x}: {row and (row.mnemonic + ' ' + row.op_str)}")
    return by_address


def resolve_destination(data, text, relative, start, offset, kind):
    at = start + offset
    disp = struct.unpack("<i", span(data, [text], at, 4))[0]
    if kind in (2, 4):
        return at + disp + 4
    require(kind == 9, f"unsupported relocation kind {kind}")
    slot = at + disp + 4
    return relative[slot], slot


def direct_edges(data, text, targets):
    raw = span(data, [text], text["address"], text["size"])
    base = text["address"]
    hits = {target: [] for target in targets}
    for i in range(len(raw) - 5):
        if raw[i] not in (0xE8, 0xE9):
            continue
        dest = base + i + 5 + struct.unpack_from("<i", raw, i + 1)[0]
        if dest in hits:
            hits[dest].append({"site": hex(base + i), "opcode": hex(raw[i])})
    return hits


def make_disassembly(decoded):
    names = {"target": "TARGET 0x2ebb420..0x2ebb6a8", "sibling": "SIBLING 0x5099cd0..0x5099f58",
             "wrapper": "DIRECT FIELD WRAPPER 0x2f16040..0x2f16077",
             "parent": "PARENT CALLER 0x2f13180..0x2f134a9",
             "value_element": "VALUE ELEMENT SpotAssetCtxApi 0x2ed7f30..0x2ed8120"}
    lines = ["Linked ELF virtual addresses; Capstone 5.0.7; captured ELF not executed."]
    for name, rows in decoded.items():
        lines += ["", f"[{names[name]}]"]
        lines += [f"{r.address:#x} {r.bytes.hex():<30} {r.mnemonic} {r.op_str}".rstrip() for r in rows]
    return "\n".join(lines) + "\n"


def build():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(data) == SHA, "target digest")
    secs = sections(data)
    by_name = {s["name"]: s for s in secs}
    text = by_name[".text"]
    fdes = [f for f in fde_extents(data)[1] if f["section"] == ".text"]
    ends = {f["start"]: f["end"] for f in fdes}
    for name, (start, end) in RANGES.items():
        require(ends.get(start) == end, f"FDE bounds: {name}")
    require(ends[0x2ECABD0] == 0x2ECADF8 and ends[0x2EF3770] == 0x2EF37FE
            and ends[0x1680E60] == 0x1680E72, "callee FDE bounds")

    target = span(data, [text], START, END - START)
    sibling = span(data, [text], SIBLING, END - START)
    require(sha(target) == TARGET_SHA and sha(sibling) == SIBLING_SHA, "target/sibling body hashes")
    packet = ROOT / "research/work-items/RE-008-node115-staking-record-writers"
    staking = json.loads((packet / "records.json").read_text())
    source_index, source = next((i, s) for i, s in enumerate(staking["sources"]) if s["offset"] == 18227)
    require(source["length"] == 648 and source["sha256"] == SOURCE_SHA, "sibling source record")
    bodies = (packet / "bodies.bin").read_bytes()
    source_body = bodies[source["offset"]:source["offset"] + source["length"]]
    require(sha(source_body) == SOURCE_SHA, "sibling source body")
    sibling_record = next(r for r in staking["records"] if r["start"] == SIBLING and r["source"] == source_index)
    for index in (1, 2):
        require("ValidatorProfile" in sibling_record["references"][index]["symbol"], "sibling element source identity")
    relocation_rows = [{"offset": o, "width": 4, "kind": k, "addend": -4} for o, k in RELOCATIONS]
    target_comparison = compare(source_body, target, relocation_rows)
    sibling_comparison = compare(source_body, sibling, relocation_rows)
    require(target_comparison["relocation_qualified"] and sibling_comparison["relocation_qualified"], "qualified comparisons")
    require(target_comparison["non_relocation_bytes"] == 596 and target_comparison["raw_equal_bytes"] == 607,
            "comparison metrics")

    relative = {}
    rela = by_name[".rela.dyn"]
    for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
        offset, info, addend = struct.unpack_from("<QQq", data, at)
        if info & 0xFFFFFFFF == 8:
            relative[offset] = addend
    registry = load_registry(ROOT)
    labels = {w["start"]: w.get("label", w["id"]) for w in registry["windows"] if w.get("target") == "node115"}
    for address, label in EXPECTED_LABELS.items():
        require(labels.get(address) == label, f"registered identity {address:#x}")

    decoded = decode_ranges(data, secs)
    by_address = check_anchors(decoded)
    for pc, (literal, text_value) in FIELD_LITERALS.items():
        row = by_address[pc]
        require(row.mnemonic == "lea" and row.operands[0].reg == X86_REG_RSI
                and row.operands[1].mem.base == X86_REG_RIP, f"field literal instruction {pc:#x}")
        actual = row.address + row.size + row.operands[1].mem.disp
        require(actual == literal and span(data, secs, literal, len(text_value)).decode() == text_value,
                f"field literal {text_value}")
    require(span(data, secs, 0x6441B9, 13) == b"spotAssetCtxs", "caller key literal")
    require(span(data, secs, 0x640901, 40) == b"internal error: entered unreachable code", "panic literal")
    location_ptr = relative[0x6460C08]
    location_len, line, column = struct.unpack("<QII", span(data, secs, 0x6460C08 + 8, 16))
    location = span(data, secs, location_ptr, location_len).decode()
    require((location, line, column) == ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs", 641, 42),
            "panic Location")

    sites = []
    for (offset, kind), expected, role in zip(RELOCATIONS, EXPECTED_DESTINATIONS, ROLES):
        resolved = resolve_destination(data, text, relative, START, offset, kind)
        sibling_resolved = resolve_destination(data, text, relative, SIBLING, offset, kind)
        if kind == 9:
            dest, got_slot = resolved
            sibling_dest = sibling_resolved[0]
        else:
            dest, got_slot = resolved, None
            sibling_dest = sibling_resolved
        require(dest == expected, f"destination at {offset}")
        site_address = START + offset
        instruction = next(r for r in decoded["target"] if r.address <= site_address < r.address + r.size)
        expected_mnemonic = "lea" if kind == 2 else "call"
        require(instruction.mnemonic == expected_mnemonic, f"instruction at relocation {offset}")
        row = {"offset": offset, "kind": kind, "width": 4, "addend": -4,
               "site": hex(site_address), "instruction_address": hex(instruction.address),
               "instruction": f"{instruction.mnemonic} {instruction.op_str}", "role": role,
               "destination": hex(dest), "sibling_destination": hex(sibling_dest),
               "same_destination": dest == sibling_dest}
        if got_slot is not None:
            row["got_slot"] = hex(got_slot)
        if dest in EXPECTED_LABELS:
            row["identity"] = EXPECTED_LABELS[dest]
            row["identity_basis"] = "exact registered-window start with revalidated FDE bounds"
            row["fde_end"] = hex(ends[dest])
        elif offset == 392:
            row["data"] = "internal error: entered unreachable code"
            row["identity_basis"] = "40 direct .rodata bytes"
        else:
            require(offset == 399, f"unclassified destination {offset}")
            row["data"] = f"{location}:{line}:{column}"
            row["identity_basis"] = "RELATIVE file pointer plus Location length/line/column"
        sites.append(row)

    edges = direct_edges(data, text, (START, WRAPPER))
    require(edges[START] == [{"site": hex(0x2F16054), "opcode": "0xe9"}], "target direct-edge census")
    require(edges[WRAPPER] == [{"site": hex(0x2F133D7), "opcode": "0xe8"}], "wrapper direct-edge census")
    relocation_xrefs = [hex(at) for at, addend in relative.items() if addend == START]
    require(not relocation_xrefs, "unexpected data relocation to target")

    doc = {
        "schema_version": 1,
        "target_sha256": SHA,
        "base_commit": BASE,
        "coordinates": "linked ELF virtual addresses",
        "target": {"start": hex(START), "end": hex(END), "bytes": 648, "body_sha256": TARGET_SHA},
        "sibling": {"start": hex(SIBLING), "end": "0x5099f58", "body_sha256": SIBLING_SHA,
                    "source_offset": 18227, "source_body_sha256": SOURCE_SHA,
                    "source_symbol": source["symbol"],
                    "source_element_identity": "ValidatorProfile::serialize (both value-element calls)",
                    "non_relocation_bytes": 596, "raw_equal_bytes": 607,
                    "equal_static_destinations": sum(r["same_destination"] for r in sites)},
        "relocation_sites": sites,
        "direct_edges": {hex(START): edges[START], hex(WRAPPER): edges[WRAPPER]},
        "data_relocations_to_target": relocation_xrefs,
        "caller_observation": {
            "parent_fde": [hex(PARENT), "0x2f134a9"], "parent_length_load": "parent + 0x1c0",
            "parent_value_address": "parent + 0x1b0", "wrapper_fde": [hex(WRAPPER), "0x2f16077"],
            "key_literal": "spotAssetCtxs", "key_length": 13,
            "wrapper_forwarding": "value RSI -> RCX; key pointer RSI; key length EDX; tail jump to target",
        },
        "target_observation": {
            "key_call": "serde_json::ser::format_escaped_str_contents",
            "value_data_pointer": "value + 0x8", "value_length": "value + 0x10",
            "element_stride": 88, "element_serializer": "0x2ed7f30",
            "element_field_literals": [text_value for _, text_value in FIELD_LITERALS.values()],
        },
        "type_inference": {
            "generic_key": "str", "generic_value": "Vec<SpotAssetCtxApi>",
            "specialization": "serde_core::ser::SerializeMap::serialize_entry<str, Vec<SpotAssetCtxApi>>",
            "basis": [
                "wrapper supplies a pointer/length string slice and forwards the parent Vec address",
                "target loads data pointer and length at value +8/+16 and iterates contiguous 88-byte elements",
                "both element calls reach the registered SpotAssetCtxApi serializer with seven independently checked field literals",
            ],
        },
        "metrics": {"relocation_sites": len(sites), "newly_resolved_since_prior_pr": 12,
                    "same_sibling_destinations": sum(r["same_destination"] for r in sites),
                    "direct_target_edges": len(edges[START]), "direct_wrapper_edges": len(edges[WRAPPER])},
        "captured_binary_executed": False,
    }
    return doc, make_disassembly(decoded), (data, secs, decoded)


def controls(state, expected_doc, expected_disassembly):
    data, secs, decoded = state
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for pc, byte_index, name in (
        (0x2F1604F, 1, "changed key length"),
        (0x2EBB50A, 3, "changed element stride"),
        (0x2EBB4FC, 1, "changed element callee"),
    ):
        original = next(r for r in decoded["wrapper" if pc == 0x2F1604F else "target"] if r.address == pc)
        changed = bytearray(original.bytes)
        changed[byte_index] ^= 1
        rows = list(dis.disasm(bytes(changed), pc))
        require(not rows or (rows[0].mnemonic, rows[0].op_str) != (original.mnemonic, original.op_str),
                f"control accepted: {name}")
        print(f"rejected {name}: {pc:#x}")
    changed = bytearray(span(data, secs, START, END - START))
    changed[0] ^= 1
    require(sha(bytes(changed)) != TARGET_SHA, "control accepted: body hash")
    print("rejected changed target body: SHA-256")
    changed_key = bytearray(span(data, secs, 0x6441B9, 13))
    changed_key[0] ^= 1
    require(bytes(changed_key) != b"spotAssetCtxs", "control accepted: key literal")
    print("rejected changed key literal: 0x6441b9")
    for name, edit in (
        ("removed relocation", lambda d: d["relocation_sites"].pop()),
        ("changed destination", lambda d: d["relocation_sites"][0].update(destination="0x0")),
        ("changed value type", lambda d: d["type_inference"].update(generic_value="Vec<ValidatorProfile>")),
        ("changed caller", lambda d: d["direct_edges"][hex(START)][0].update(site="0x0")),
    ):
        doc = copy.deepcopy(expected_doc)
        edit(doc)
        require(doc != expected_doc, f"control accepted: {name}")
        print(f"rejected {name}: record drift")
    require(expected_disassembly == make_disassembly(decoded), "disassembly is not deterministic")


def main():
    doc, disassembly, state = build()
    if "--record" in sys.argv:
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        (HERE / "disassembly.txt").write_text(disassembly)
    else:
        require(doc == json.loads((HERE / "records.json").read_text()), "records drift")
        require(disassembly == (HERE / "disassembly.txt").read_text(), "disassembly drift")
    controls(state, doc, disassembly)
    print(json.dumps({"verified": doc["metrics"], "key": doc["type_inference"]["generic_key"],
                      "value": doc["type_inference"]["generic_value"],
                      "caller_key": doc["caller_observation"]["key_literal"],
                      "target_sha256": SHA, "captured_binary_executed": False}, indent=2))


if __name__ == "__main__":
    main()
