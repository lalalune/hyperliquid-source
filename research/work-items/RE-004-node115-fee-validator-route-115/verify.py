#!/usr/bin/env python3
"""Bind the node #115 fee-schedule validator to its request-validation route."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CALLER_FDE = (0x3C18A80, 0x3C193C5)
VALIDATOR_FDE = (0x36A1C20, 0x36A31FF)
DIRECT_CALL = 0x3C190FB
DIRECT_BYTES = bytes.fromhex("e8208ba8ff")
VALIDATOR = 0x36A1C20
SLOT = 0x64E6B88
SLOT_TARGET = 0x3C18A80
INDIRECT_CALLS = {
    0x28D3A49: bytes.fromhex("ff153931c103"),
    0x5392B0F: bytes.fromhex("ff1573401501"),
    0x539D92F: bytes.fromhex("ff1553921401"),
}
CALLER_FDES = {
    0x28D3A49: (0x28CD7A0, 0x28D8AC4),
    0x5392B0F: (0x538CD30, 0x5397B4D),
    0x539D92F: (0x5397B50, 0x53A296D),
}
STATUS_BYTES = {
    0x3C19100: bytes.fromhex("84c0"),
    0x3C1910A: bytes.fromhex("7429"),
    0x3C1912E: bytes.fromhex("66c703a201"),
    0x3C19135: bytes.fromhex("66c703a100"),
}
INPUT_BYTES = {
    0x3C190E5: bytes.fromhex("488d742460"),
    0x3C190EA: bytes.fromhex("bab0000000"),
    0x3C190EF: bytes.fromhex("4889df"),
    0x3C190F2: bytes.fromhex("ff1510648c02"),
    0x3C190F8: bytes.fromhex("4889df"),
}


class Reject(ValueError):
    pass


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_tuple(CALLER_FDE, "caller fde")
    _exact_pinned(CALLER_FDE, "caller fde")
    _exact_dict(CALLER_FDES, "caller fdes")
    _exact_pinned(CALLER_FDES, "caller fdes")
    _exact_bytes(DIRECT_BYTES, "direct bytes")
    _exact_int(DIRECT_CALL, "direct call", 1 << 512, -(1 << 512))
    _exact_dict(INDIRECT_CALLS, "indirect calls")
    _exact_pinned(INDIRECT_CALLS, "indirect calls")
    _exact_dict(INPUT_BYTES, "input bytes")
    _exact_pinned(INPUT_BYTES, "input bytes")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SLOT, "slot", 1 << 512, -(1 << 512))
    _exact_int(SLOT_TARGET, "slot target", 1 << 512, -(1 << 512))
    _exact_dict(STATUS_BYTES, "status bytes")
    _exact_pinned(STATUS_BYTES, "status bytes")
    _exact_path(TARGET, "target")
    _exact_int(VALIDATOR, "validator", 1 << 512, -(1 << 512))
    _exact_tuple(VALIDATOR_FDE, "validator fde")
    _exact_pinned(VALIDATOR_FDE, "validator fde")

def read_va(data: bytes, address: int, size: int) -> bytes:
    _exact_image_data(data, "data")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    matches = [s for s in sections(data)
               if s["type"] != 8 and s["address"] <= address
               and address + size <= s["address"] + s["size"]]
    if len(matches) != 1:
        raise Reject(f"no unique file-backed mapping at {address:#x}")
    section = matches[0]
    offset = section["offset"] + address - section["address"]
    return data[offset:offset + size]


def relative_relocations(data: bytes) -> dict[int, int]:
    _exact_image_data(data, "data")
    result = {}
    for section in sections(data):
        if section["type"] != 4:
            continue
        if section["size"] % 24:
            raise Reject(f"truncated RELA section {section['name']}")
        for offset in range(section["offset"], section["offset"] + section["size"], 24):
            where, info, addend = struct.unpack_from("<QQq", data, offset)
            if info & 0xFFFFFFFF == 8:
                result[where] = addend
    return result


def indirect_slot_calls(data: bytes, slot: int) -> list[int]:
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    text = next(section for section in sections(data) if section["name"] == ".text")
    code = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    cursor = 0
    while True:
        cursor = code.find(b"\xff\x15", cursor)
        if cursor < 0:
            return sites
        if cursor + 6 <= len(code):
            target = text["address"] + cursor + 6 + struct.unpack_from("<i", code, cursor + 2)[0]
            if target == slot:
                sites.append(text["address"] + cursor)
        cursor += 1


def direct_call_xrefs(data: bytes, target: int) -> list[int]:
    _exact_image_data(data, "data")
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    text = next(section for section in sections(data) if section["name"] == ".text")
    code = data[text["offset"]:text["offset"] + text["size"]]
    sites = []
    cursor = 0
    while True:
        cursor = code.find(b"\xe8", cursor)
        if cursor < 0:
            return sites
        if cursor + 5 <= len(code):
            destination = text["address"] + cursor + 5 + struct.unpack_from("<i", code, cursor + 1)[0]
            if destination == target:
                sites.append(text["address"] + cursor)
        cursor += 1


def verify_facts(data: bytes, *, check_digest: bool = True) -> dict:
    _exact_image_data(data, "data")
    _exact_bool(check_digest, "check_digest")
    digest = hashlib.sha256(data).hexdigest()
    if check_digest and digest != SHA256:
        raise Reject(f"target SHA-256 mismatch: {digest}")
    _, fdes, _ = fde_extents(data)

    def require_fde(address: int, expected: tuple[int, int]) -> None:
        matches = [(row["start"], row["end"]) for row in fdes
                   if row["start"] <= address < row["end"]]
        if matches != [expected]:
            raise Reject(f"unexpected unwind extent at {address:#x}: {matches}")

    require_fde(DIRECT_CALL, CALLER_FDE)
    require_fde(VALIDATOR, VALIDATOR_FDE)
    for callsite, expected in CALLER_FDES.items():
        require_fde(callsite, expected)

    raw = read_va(data, DIRECT_CALL, len(DIRECT_BYTES))
    if raw != DIRECT_BYTES:
        raise Reject("direct validator call bytes changed")
    target = DIRECT_CALL + len(raw) + struct.unpack_from("<i", raw, 1)[0]
    if target != VALIDATOR:
        raise Reject("direct call no longer targets the fee-schedule validator")
    if direct_call_xrefs(data, VALIDATOR) != [DIRECT_CALL]:
        raise Reject("raw direct-call xref set changed")

    for address, expected in STATUS_BYTES.items():
        if read_va(data, address, len(expected)) != expected:
            raise Reject(f"status/result anchor changed at {address:#x}")
    for address, expected in INPUT_BYTES.items():
        if read_va(data, address, len(expected)) != expected:
            raise Reject(f"validator input setup changed at {address:#x}")

    if indirect_slot_calls(data, SLOT) != sorted(INDIRECT_CALLS):
        raise Reject("indirect slot callsite set changed")
    for address, expected in INDIRECT_CALLS.items():
        if read_va(data, address, len(expected)) != expected:
            raise Reject(f"indirect caller bytes changed at {address:#x}")
    if relative_relocations(data).get(SLOT) != SLOT_TARGET:
        raise Reject("relative relocation no longer binds the validator-caller slot")

    return {
        "target_sha256": digest,
        "direct_validator_call": {
            "callsite": hex(DIRECT_CALL), "target": hex(VALIDATOR),
            "caller_fde_unwind_range": [hex(v) for v in CALLER_FDE],
            "validator_fde_unwind_range": [hex(v) for v in VALIDATOR_FDE],
            "raw_direct_call_xrefs": 1,
        },
        "validator_caller_registration": {
            "relative_slot": hex(SLOT), "relocated_callee": hex(SLOT_TARGET),
            "indirect_calls": [
                {"callsite": hex(site), "caller_fde_unwind_range": [hex(v) for v in CALLER_FDES[site]]}
                for site in sorted(INDIRECT_CALLS)
            ],
        },
        "result_observation": {
            "source_pointer_setup": "&[rsp+0x60] in RSI at 0x3c190e5",
            "byte_count_setup": "0xb0 in EDX at 0x3c190ea",
            "preceding_indirect_helper_slot": "0x64df508 at 0x3c190f2",
            "test_al": "0x3c19100", "false_branch": "0x3c19135",
            "true_status_store": "0x1a2 at 0x3c1912e",
            "false_status_store": "0xa1 at 0x3c19135",
        },
        "captured_binary_executed": False,
        "maker_taker_labels_recovered": False,
        "trade_fee_to_ledger_composition_proven": False,
    }


def main() -> None:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=TARGET)
    args = parser.parse_args()
    print(json.dumps(verify_facts(args.target.read_bytes()), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
