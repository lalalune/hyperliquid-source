#!/usr/bin/env python3
"""Verify node #115's compiler_builtins libm FMA backend dispatch statically."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from elf_index import sections


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts/node/115/hl-node"
CENSUS = ROOT / "research/work-items/RE-002-node115-std-census/census.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BYTES = 105_896_032

WINDOWS = {
    "full_availability_fma": (0x63F0210, 0x63F0221),
    "fma_fallback": (0x63F0230, 0x63F0679),
    "fma_initializer": (0x63F06A0, 0x63F0711),
    "load_x86_features": (0x63F0730, 0x63F08D9),
}
DISPATCH_SLOT = 0x64FFE00
INITIALIZED_FEATURE_BYTE = 0x6728920
FMA3_ENTRY = 0x63F0680
FMA4_ENTRY = 0x63F0690
FALLBACK_ENTRY = 0x63F0230


class EvidenceError(ValueError):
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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_path(CENSUS, "census")
    _exact_int(DISPATCH_SLOT, "dispatch slot", 1 << 64, -(1 << 63))
    _exact_int(FALLBACK_ENTRY, "fallback entry", 1 << 64, -(1 << 63))
    _exact_int(FMA3_ENTRY, "fma3 entry", 1 << 64, -(1 << 63))
    _exact_int(FMA4_ENTRY, "fma4 entry", 1 << 64, -(1 << 63))
    _exact_int(INITIALIZED_FEATURE_BYTE, "initialized feature byte", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_int(TARGET_BYTES, "target bytes", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_dict(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def _require(ok: bool, message: str) -> None:
    _exact_condition(ok, message)
    if not ok:
        raise EvidenceError(message)


def _read_va(data: bytes, address: int, size: int) -> bytes:
    _exact_image_data(data)
    _exact_tables()
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    matches = [s for s in sections(data)
               if s["type"] != 8 and s["address"] <= address
               and address + size <= s["address"] + s["size"]]
    _require(len(matches) == 1, f"VA {address:#x}+{size:#x} has no unique file mapping")
    s = matches[0]
    offset = s["offset"] + address - s["address"]
    return data[offset:offset + size]


def _rel32_target(data: bytes, address: int, opcode: bytes, length: int) -> int:
    _exact_image_data(data)
    _exact_tables()
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_bytes(opcode, "opcode")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    ins = _read_va(data, address, length)
    _require(ins.startswith(opcode), f"unexpected opcode at {address:#x}")
    displacement = struct.unpack_from("<i", ins, length - 4)[0]
    return address + length + displacement


def _rel8_target(data: bytes, address: int, opcode: bytes) -> int:
    _exact_image_data(data)
    _exact_tables()
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_bytes(opcode, "opcode")
    ins = _read_va(data, address, 2)
    _require(ins[:1] == opcode, f"unexpected short-branch opcode at {address:#x}")
    displacement = struct.unpack_from("<b", ins, 1)[0]
    return address + 2 + displacement


def _relocations(data: bytes) -> dict[int, tuple[int, int, int]]:
    _exact_image_data(data)
    _exact_tables()
    sec = next((s for s in sections(data) if s["name"] == ".rela.dyn"), None)
    _require(sec is not None and sec["size"] % 24 == 0,
             "missing or malformed .rela.dyn")
    raw = data[sec["offset"]:sec["offset"] + sec["size"]]
    result: dict[int, tuple[int, int, int]] = {}
    for offset, info, addend in struct.iter_unpack("<QQq", raw):
        if offset in (0x64E0FD0, DISPATCH_SLOT):
            _require(offset not in result, f"duplicate relocation at {offset:#x}")
            result[offset] = (info >> 32, info & 0xFFFFFFFF, addend)
    return result


def _census_records() -> dict[str, dict]:
    _exact_tables()
    records = json.loads(CENSUS.read_text(encoding="utf-8"))["records"]
    selected = {}
    for label, (start, end) in WINDOWS.items():
        hits = [r for r in records if r.get("start") == start and r.get("end") == end]
        _require(len(hits) == 1, f"std census does not uniquely bind {label}")
        selected[label] = hits[0]
    expected = {
        "full_availability_fma": "full_availability3fma",
        "fma_fallback": "fma12fma_fallback",
        "fma_initializer": "fma11initializer",
        "load_x86_features": "load_x86_features",
    }
    for label, needle in expected.items():
        _require(needle in selected[label]["symbol"],
                 f"std census symbol changed for {label}")
    return selected


def analyze(data: bytes) -> dict:
    _exact_image_data(data)
    _exact_tables()
    _require(len(data) == TARGET_BYTES, f"wrong target size: {len(data)}")
    digest = hashlib.sha256(data).hexdigest()
    _require(digest == TARGET_SHA256, f"wrong target digest: {digest}")
    census = _census_records()
    bodies = {}
    for label, (start, end) in WINDOWS.items():
        body = _read_va(data, start, end - start)
        _require(hashlib.sha256(body).hexdigest() == census[label]["target_body_sha256"],
                 f"{label} bytes disagree with the pinned std census")
        bodies[label] = body

    table = _relocations(data)
    expected_relocations = {
        0x64E0FD0: (0, 8, 0x63F0210),
        DISPATCH_SLOT: (0, 8, 0x63F06A0),
    }
    _require(table == expected_relocations, "FMA dispatch relocations changed")

    wrapper_slot = _rel32_target(data, 0x63F0214, bytes.fromhex("488b05"), 7)
    initializer_cache = _rel32_target(data, 0x63F06A0, bytes.fromhex("8b05"), 6)
    _require(wrapper_slot == DISPATCH_SLOT, "FMA wrapper no longer loads dispatch slot")
    _require(initializer_cache == INITIALIZED_FEATURE_BYTE,
             "initializer no longer loads its feature byte")
    _require(_read_va(data, 0x63F021B, 2) == bytes.fromhex("ffd0"),
             "full_availability::fma no longer calls through the slot")

    cold_target = _rel8_target(data, 0x63F06A8, b"\x79")
    load_call = _rel32_target(data, 0x63F06EB, b"\xe8", 5)
    _require(cold_target == 0x63F06D4, "cold-cache branch changed")
    _require(load_call == WINDOWS["load_x86_features"][0],
             "initializer no longer calls load_x86_features")
    fma4_target = _rel32_target(data, 0x63F06B3, bytes.fromhex("488d15"), 7)
    fallback_target = _rel32_target(data, 0x63F06AC, bytes.fromhex("488d0d"), 7)
    fma3_target = _rel32_target(data, 0x63F06C0, bytes.fromhex("488d05"), 7)
    store_slot = _rel32_target(data, 0x63F06CB, bytes.fromhex("488905"), 7)
    _require((fma3_target, fma4_target, fallback_target, store_slot)
             == (FMA3_ENTRY, FMA4_ENTRY, FALLBACK_ENTRY, DISPATCH_SLOT),
             "initializer's selected implementation addresses changed")
    _require(_read_va(data, 0x63F06AA, 2) == bytes.fromhex("84c0"),
             "initializer's FMA4 feature-bit test changed")
    _require(_read_va(data, 0x63F06BE, 2) == bytes.fromhex("a840"),
             "initializer's FMA3 feature-bit test changed")
    _require(_read_va(data, 0x63F06BA, 4) == bytes.fromhex("480f49d1"),
             "FMA4/fallback conditional selection changed")
    _require(_read_va(data, 0x63F06C7, 4) == bytes.fromhex("480f44c2"),
             "FMA3 conditional selection changed")

    xgetbv_call = _rel32_target(data, 0x63F0839, b"\xe8", 5)
    _require(xgetbv_call == 0x63F0720, "feature loader's XGETBV helper call changed")
    _require(_read_va(data, 0x63F0722, 3) == bytes.fromhex("0f01d0"),
             "XCR0 helper no longer contains XGETBV")
    xsave_skip = _rel8_target(data, 0x63F082C, b"\x75")
    xcr0_skip = _rel8_target(data, 0x63F0845, b"\x75")
    _require((xsave_skip, xcr0_skip) == (0x63F0884, 0x63F087C),
             "XSAVE/XCR0 failure branches changed")
    _require(_read_va(data, 0x63F0824, 8) == bytes.fromhex("f7d1f7c10000000c"),
             "XSAVE/OSXSAVE presence gate changed")
    _require(_read_va(data, 0x63F0842, 3) == bytes.fromhex("f6c106"),
             "XCR0 XMM/YMM state mask changed")
    _require(_read_va(data, 0x63F0845, 2) == bytes.fromhex("7535"),
             "XCR0 XMM/YMM failure branch changed")
    _require(_read_va(data, 0x63F0849, 8) == bytes.fromhex("41c1ec064183e440"),
             "FMA3 output bit no longer derives from leaf 1 ECX bit 12")
    _require(_read_va(data, 0x63F07D5, 5) == bytes.fromhex("b801000080"),
             "extended feature query no longer selects leaf 0x80000001")
    _require(_read_va(data, 0x63F07E4, 10).startswith(bytes.fromhex("f7c10000010041")),
             "FMA4 feature test changed")
    _require(_read_va(data, 0x63F0894, 0x36) == bytes.fromhex(
        "4881f263414d444809ca741c4489f148ba4879676f6e47656e"
        "4831d34881f175696e654809d9750e89c181c9800000004584db0f44c1"),
             "vendor-gated FMA4 feature-bit write changed")

    fma3 = _read_va(data, FMA3_ENTRY, 6)
    fma4 = _read_va(data, FMA4_ENTRY, 7)
    _require(fma3 == bytes.fromhex("c4e2f1a9c2c3"), "FMA3 entry bytes changed")
    _require(fma4 == bytes.fromhex("c4e3f96bc210c3"), "FMA4 entry bytes changed")
    _require(bodies["fma_fallback"].startswith(bytes.fromhex("41574156")),
             "fallback FDE bytes changed")

    return {
        "schema_version": 1,
        "task": "RE-002",
        "target": {"path": "artifacts/node/115/hl-node", "bytes": len(data),
                   "sha256": TARGET_SHA256},
        "question": "How does node #115 choose its compiler_builtins libm fma backend?",
        "census": {
            label: {"range": f"{start:#x}..{end:#x}", "bytes": end - start,
                   "sha256": census[label]["target_body_sha256"],
                   "source_sha256": census[label]["source_body_sha256"],
                   "symbol": census[label]["symbol"]}
            for label, (start, end) in WINDOWS.items()
        },
        "dispatch": {
            "wrapper": "full_availability::fma loads and calls the function pointer at 0x64ffe00",
            "slot": f"{DISPATCH_SLOT:#x}",
            "slot_relocations": {f"{k:#x}": f"{v[2]:#x}" for k, v in table.items()},
            "cached_feature_byte": f"{INITIALIZED_FEATURE_BYTE:#x}",
            "initialized_marker": "bit 31",
            "features": {
                "fma3": {"bit": 6, "source": "CPUID leaf 1 ECX bit 12",
                         "xcr0_gate": "XSAVE and OSXSAVE bits 26/27; XCR0 bits 1/2",
                         "skip_targets": {"missing_xsave_or_osxsave": f"{xsave_skip:#x}",
                                          "missing_xmm_or_ymm_state": f"{xcr0_skip:#x}"}},
                "fma4": {"bit": 7, "source": "CPUID leaf 0x80000001 ECX bit 16",
                         "vendor_gate": ["AuthenticAMD", "HygonGenuine"],
                         "xcr0_gate": "none observed in this feature-byte path"},
            },
            "selected_entries": {
                "fma3": {"address": f"{FMA3_ENTRY:#x}", "bytes": fma3.hex(),
                         "instruction": "VFMADD213SD"},
                "fma4": {"address": f"{FMA4_ENTRY:#x}", "bytes": fma4.hex(),
                         "instruction": "VFMADDSD four-operand form"},
                "fallback": {"address": f"{FALLBACK_ENTRY:#x}",
                             "fde": "0x63f0230..0x63f0679"},
            },
            "priority": "FMA3 bit 6 selects first; otherwise FMA4 bit 7; otherwise fallback",
            "xcr0_implication": "This packet records the observed bit-7 path only; it does not assess OS-state safety or runtime consequences.",
        },
        "captured_code_executed": False,
        "component_gate_changed": False,
    }


def generate(output: Path | None = None) -> dict:
    if output is not None:
        _exact_path(output, "output")
    _exact_tables()
    report = analyze(TARGET.read_bytes())
    if output is not None:
        output.mkdir(parents=True, exist_ok=True)
        (output / "records.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    packet = ROOT / "research/work-items/RE-002-node115-libm-fma-dispatch"
    report = generate(packet if args.write else None)
    print(f"verified FMA3/FMA4 backend dispatch for #115 at {report['dispatch']['slot']}")
