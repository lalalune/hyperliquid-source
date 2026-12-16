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
    _exact_path(ROOT, "root")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def require(condition: bool, message: str) -> None:
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise EvidenceError(message)


def verify(data: bytes, check_identity: bool = True) -> dict:
    _exact_image_data(data, "data")
    _exact_bool(check_identity, "check_identity")
    _exact_tables()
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
    _exact_image_data(data, "data")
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


def main() -> None:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    data = args.target.read_bytes()
    print(json.dumps(self_test(data) if args.self_test else verify(data),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
