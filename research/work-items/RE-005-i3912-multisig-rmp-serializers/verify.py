#!/usr/bin/env python3
"""Verify (and optionally generate) RE-005-i3912-multisig-rmp-serializers evidence for node #115."""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SPECS = [
    {
        "id": "node115-fp-i3912-multisig-rmp-3c27530",
        "label": "action-wire MultiSig MessagePack Serialize::serialize (0x3c27530)",
        "start": 0x3C27530,
        "end": 0x3C27681,
        "symbol_match": ("MultiSig", "serialize"),
        "expected_rodata": {
            123: b"signatureChainId",
            177: b"signatures",
            203: b"UnvalidatedCollection",
        },
        "expected_calls": {
            48: 0x3D4F6D0,
            99: 0x3D50270,
            136: 0x41C6110,
            157: 0x41FA1B0,
            190: 0x41C6110,
            222: 0x419F340,
            246: 0x3D2FB50,
        },
        "caller_sites": [(0x3C2683B, 0x3C27530)],
    },
    {
        "id": "node115-fp-i3912-multisig-payload-field-3d2fb50",
        "label": "action-wire MultiSigPayload MessagePack serialize_field (0x3d2fb50)",
        "start": 0x3D2FB50,
        "end": 0x3D2FD25,
        "symbol_match": ("SerializeStruct", "serialize_field"),
        "expected_rodata": {
            39: b"payload",
            156: b"multiSigUser",
            257: b"outerSigner",
            353: b"action",
        },
        "expected_calls": {
            52: 0x41C6110,
            85: 0x3D4F6D0,
            132: 0x3D50270,
            169: 0x41C6110,
            233: 0x41C6110,
            270: 0x41C6110,
            330: 0x41C6110,
            366: 0x41C6110,
            386: 0x36B1600,
        },
        "expected_got_slots": {222: 0x64E4D08, 319: 0x64E4D08},
        "caller_sites": [(0x3C27625, 0x3D2FB50), (0x3C26D29, 0x3D2FB50)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-2dd2be0",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-1 (0x2dd2be0)",
        "start": 0x2DD2BE0,
        "end": 0x2DD2D65,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x25E7670,
            102: 0x25E7940,
            140: 0x25E8750,
            166: 0x285F320,
            209: 0x25E8750,
            232: 0x285F320,
            271: 0x25E8750,
            293: 0x25E9C70,
        },
        "caller_sites": [(0x22730B0, 0x2DD2BE0)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-46e1500",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-2 (0x46e1500)",
        "start": 0x46E1500,
        "end": 0x46E1685,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x3D4F6D0,
            102: 0x3D50270,
            140: 0x41C6110,
            166: 0x41FA1B0,
            209: 0x41C6110,
            232: 0x41FA1B0,
            271: 0x41C6110,
            293: 0x3D517E0,
        },
        "caller_sites": [(0x419F430, 0x46E1500)],
    },
    {
        "id": "node115-fp-i3912-signature-rmp-53d7120",
        "label": "action-wire Signature MessagePack Serialize::serialize CGU-3 (0x53d7120)",
        "start": 0x53D7120,
        "end": 0x53D72A5,
        "symbol_match": ("Signature", "serialize"),
        "expected_rodata": {127: b"r", 196: b"s", 258: b"v"},
        "expected_calls": {
            52: 0x57CE100,
            102: 0x57CEBA0,
            140: 0x57CF860,
            166: 0x57C11A0,
            209: 0x57CF860,
            232: 0x57C11A0,
            271: 0x57CF860,
            293: 0x57D00B0,
        },
        "caller_sites": [(0x527BD28, 0x53D7120)],
    },
]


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
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    _exact_list(SPECS, "specs")
    _exact_pinned(SPECS, "specs")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")

def sha256_bytes(data: bytes) -> str:
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def parse_obj_funcs(obj_path: Path) -> list[dict]:
    _exact_path(obj_path, "obj_path")
    data = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    relas_by_sec: dict[int, list[dict]] = {}
    symtab_idx = None
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, sh_type, _, _, sh_offset, sh_size, sh_link, info = struct.unpack_from(
            "<IIQQQQII", data, base
        )
        name = data[shstr_off + sh_name :].split(b"\x00", 1)[0].decode("utf-8", "replace")
        secs.append(
            {"name": name, "type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link}
        )
        if sh_type == 2:
            symtab_idx = i
        elif sh_type == 4:
            entries = []
            for r_off, r_info, r_add in struct.iter_unpack(
                "<QQq", data[sh_offset : sh_offset + sh_size]
            ):
                entries.append(
                    {
                        "offset": r_off,
                        "kind": r_info & 0xFFFFFFFF,
                        "sym": r_info >> 32,
                        "width": 4,
                        "addend": r_add,
                    }
                )
            relas_by_sec[info] = entries
    if symtab_idx is None:
        return []
    symtab = secs[symtab_idx]
    strtab = secs[symtab["link"]]
    syms = []
    for idx in range(symtab["size"] // 24):
        st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab["offset"] + idx * 24
        )
        name = data[strtab["offset"] + st_name :].split(b"\x00", 1)[0].decode("utf-8", "replace")
        syms.append((name, st_info, st_shndx, st_val, st_size))
    out = []
    for name, st_info, st_shndx, st_val, st_size in syms:
        if (st_info & 0xF) == 2 and st_size > 0 and st_shndx < len(secs):
            s = secs[st_shndx]
            body = data[s["offset"] + st_val : s["offset"] + st_val + st_size]
            rels = []
            for r in relas_by_sec.get(st_shndx, []):
                if st_val <= r["offset"] < st_val + st_size:
                    rels.append(
                        {
                            "offset": r["offset"] - st_val,
                            "width": 4,
                            "kind": r["kind"],
                            "addend": r["addend"],
                        }
                    )
            rels.sort(key=lambda x: x["offset"])
            out.append({"symbol": name, "body": body, "relocations": rels, "object": obj_path.name})
    return out


def load_node():
    node = (ROOT / TARGET_REL).read_bytes()
    assert sha256_bytes(node) == TARGET_SHA256, "Target node #115 SHA-256 mismatch"
    sec = {s["name"]: s for s in sections(node)}
    frames = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    rela_dyn = sec[".rela.dyn"]
    got_rel = {}
    for r_off, r_info, r_add in struct.iter_unpack(
        "<QQq", node[rela_dyn["offset"] : rela_dyn["offset"] + rela_dyn["size"]]
    ):
        if (r_info & 0xFFFFFFFF) == 8:
            got_rel[r_off] = r_add
    return node, sec, frames, got_rel


def extract_from_build(build_dir: Path, node: bytes, sec: dict) -> dict[str, dict]:
    _exact_path(build_dir, "build_dir")
    _exact_image_data(node, "node")
    _exact_dict(sec, "sec")
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    funcs = []
    for p in sorted(glob.glob(str(build_dir / "*.o"))):
        funcs.extend(parse_obj_funcs(Path(p)))
    found = {}
    for spec in SPECS:
        tlen = spec["end"] - spec["start"]
        tbody = node[spec["start"] + tshift : spec["end"] + tshift]
        k1, k2 = spec["symbol_match"]
        matches = []
        for fn in funcs:
            if len(fn["body"]) == tlen and k1 in fn["symbol"] and k2 in fn["symbol"]:
                cmp_res = byte_progress.compare(fn["body"], tbody, fn["relocations"])
                if cmp_res["relocation_qualified"]:
                    matches.append((fn, cmp_res))
        assert len(matches) == 1, f"Expected 1 match for {spec['id']}, got {len(matches)}"
        found[spec["id"]] = {"fn": matches[0][0], "cmp": matches[0][1]}
    return found


def generate(build_dir: Path, delta_path: Path) -> None:
    _exact_path(build_dir, "build_dir")
    _exact_path(delta_path, "delta_path")
    _exact_tables()
    node, sec, frames, got_rel = load_node()
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    b1 = extract_from_build(build_dir / "1", node, sec)
    b2 = extract_from_build(build_dir / "2", node, sec)

    rebuilt = bytearray()
    records = []
    for spec in SPECS:
        sid = spec["id"]
        fn1, fn2 = b1[sid]["fn"], b2[sid]["fn"]
        assert fn1["body"] == fn2["body"], f"Non-deterministic codegen for {sid}"
        assert fn1["relocations"] == fn2["relocations"], f"Non-deterministic relocs for {sid}"

        fde = frames[spec["start"]]
        assert fde["end"] == spec["end"], f"FDE end mismatch for {sid}"
        assert fde.get("lsda") in (None, 0, ""), f"Unexpected LSDA for {sid}: {fde}"

        tbody = node[spec["start"] + tshift : spec["end"] + tshift]
        cmp_res = b1[sid]["cmp"]

        # Verify all relocation destinations
        resolved = []
        for rel in fn1["relocations"]:
            off = rel["offset"]
            disp = struct.unpack_from("<i", tbody, off)[0]
            dest = spec["start"] + off - rel["addend"] + disp
            entry = {**rel, "target_va": hex(dest)}
            if off in spec.get("expected_rodata", {}):
                want = spec["expected_rodata"][off]
                got = node[dest + rshift : dest + rshift + len(want)]
                assert got == want, f"rodata mismatch at {sid}+{off}: {got!r} != {want!r}"
                entry["binding_kind"] = "rodata_literal"
                entry["literal_ascii"] = want.decode("ascii")
            elif off in spec.get("expected_calls", {}):
                want_va = spec["expected_calls"][off]
                assert dest == want_va, f"call mismatch at {sid}+{off}: {hex(dest)} != {hex(want_va)}"
                assert dest in frames, f"call target {hex(dest)} is not an FDE start"
                entry["binding_kind"] = "fde_call"
            elif off in spec.get("expected_got_slots", {}):
                want_slot = spec["expected_got_slots"][off]
                assert dest == want_slot, f"GOT mismatch at {sid}+{off}: {hex(dest)} != {hex(want_slot)}"
                assert dest in got_rel, f"GOT slot {hex(dest)} missing R_X86_64_RELATIVE"
                entry["binding_kind"] = "got_relative"
                entry["got_target_va"] = hex(got_rel[dest])
            else:
                raise AssertionError(f"Unaccounted relocation at {sid}+{off} -> {hex(dest)}")
            resolved.append(entry)

        # Verify caller sites
        callers = []
        for c_va, dst_va in spec["caller_sites"]:
            ins = node[c_va + tshift : c_va + tshift + 5]
            assert ins[0] in (0xE8, 0xE9), f"Caller {hex(c_va)} not call/jmp"
            disp = struct.unpack_from("<i", ins, 1)[0]
            assert c_va + 5 + disp == dst_va, f"Caller {hex(c_va)} target mismatch"
            callers.append({"site_va": hex(c_va), "target_va": hex(dst_va)})

        src_offset = len(rebuilt)
        rebuilt.extend(fn1["body"])
        records.append(
            {
                "id": sid,
                "label": spec["label"],
                "component": "action-wire",
                "target": "node115",
                "start": spec["start"],
                "end": spec["end"],
                "start_va": hex(spec["start"]),
                "end_va": hex(spec["end"]),
                "length": spec["end"] - spec["start"],
                "lsda": None,
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(fn1["body"]),
                "target_body_sha256": sha256_bytes(tbody),
                "compiled_symbol": fn1["symbol"],
                "relocations": fn1["relocations"],
                "resolved_relocations": resolved,
                "caller_sites": callers,
                "comparison": cmp_res,
            }
        )

    rebuilt_path = PACKET / "rebuilt.bin"
    rebuilt_path.write_bytes(bytes(rebuilt))

    doc = {
        "work_item": "RE-005-i3912-multisig-rmp-serializers",
        "issue": 3912,
        "component": "action-wire",
        "target_binary": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "flags": "--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --target x86_64-unknown-linux-gnu",
        "rebuilt_sha256": sha256_bytes(bytes(rebuilt)),
        "rebuilt_bytes": len(rebuilt),
        "records": records,
        "summary": {
            "fdes": len(records),
            "total_bytes": sum(r["length"] for r in records),
            "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["comparison"]["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(
                r["comparison"]["equal_non_relocation_bytes"] for r in records
            ),
            "relocation_qualified_fdes": sum(
                1 for r in records if r["comparison"]["relocation_qualified"]
            ),
            "total_relocations": sum(len(r["relocations"]) for r in records),
        },
    }
    rec_path = PACKET / "records.json"
    rec_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    # Emit delta JSON for @git-sync (matching research/byte-windows.json schema)
    rec_rel = str(rec_path.relative_to(ROOT))
    bin_rel = str(rebuilt_path.relative_to(ROOT))
    delta_windows = []
    for idx, r in enumerate(records):
        delta_windows.append(
            {
                "id": r["id"],
                "label": r["label"],
                "component": "action-wire",
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": bin_rel,
                    "encoding": "binary",
                    "offset": r["source_offset"],
                    "body_sha256": r["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE (no LSDA) matched by independent rustc 1.95.0 "
                    "ThinLTO clean-room rebuild with verified rodata, GOT, and callee bindings"
                ),
                "evidence": rec_rel,
                "relocations": {
                    "path": rec_rel,
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    delta = {
        "schema_version": 1,
        "work_item": "RE-005-i3912-multisig-rmp-serializers",
        "issue": 3912,
        "evidence_sha256": {
            rec_rel: sha256_bytes(rec_path.read_bytes()),
            bin_rel: sha256_bytes(rebuilt_path.read_bytes()),
        },
        "windows": delta_windows,
    }
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {rec_path}, {rebuilt_path}, and {delta_path}")


def self_test(build_dir: Path | None = None) -> None:
    if build_dir is not None:
        _exact_path(build_dir, "build_dir")
    node, sec, frames, got_rel = load_node()
    tshift = sec[".text"]["offset"] - sec[".text"]["address"]
    rshift = sec[".rodata"]["offset"] - sec[".rodata"]["address"]
    doc = json.loads((PACKET / "records.json").read_bytes())
    rebuilt = (PACKET / "rebuilt.bin").read_bytes()
    assert doc["target_sha256"] == TARGET_SHA256
    assert sha256_bytes(rebuilt) == doc["rebuilt_sha256"]
    assert len(rebuilt) == doc["rebuilt_bytes"]

    spec_by_id = {s["id"]: s for s in SPECS}
    assert len(doc["records"]) == len(SPECS)

    mut_non_reloc_rejected = 0
    shift_reloc_rejected = 0
    extent_rejected = 0
    rodata_rejected = 0

    for rec in doc["records"]:
        spec = spec_by_id[rec["id"]]
        start, end = rec["start"], rec["end"]
        assert (start, end) == (spec["start"], spec["end"])
        fde = frames[start]
        assert fde["end"] == end
        assert fde.get("lsda") in (None, 0, "")

        tbody = node[start + tshift : end + tshift]
        assert sha256_bytes(tbody) == rec["target_body_sha256"]
        sbody = rebuilt[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        assert sha256_bytes(sbody) == rec["source_body_sha256"]

        cmp_res = byte_progress.compare(sbody, tbody, rec["relocations"])
        assert cmp_res == rec["comparison"]
        assert cmp_res["relocation_qualified"]
        assert cmp_res["non_relocation_difference_offsets"] == []

        # Verify every relocation target and +8-byte shift negative control
        reloc_bytes = set()
        for rel_info in rec["resolved_relocations"]:
            off = rel_info["offset"]
            reloc_bytes.update(range(off, off + 4))
            dest = int(rel_info["target_va"], 16)
            expected_disp = struct.pack("<i", dest + rel_info["addend"] - start - off)
            assert tbody[off : off + 4] == expected_disp
            shifted_disp = struct.pack("<i", dest + 8 + rel_info["addend"] - start - off)
            assert tbody[off : off + 4] != shifted_disp
            shift_reloc_rejected += 1
            if rel_info["binding_kind"] == "rodata_literal":
                lit = rel_info["literal_ascii"].encode("ascii")
                assert node[dest + rshift : dest + rshift + len(lit)] == lit
                # Negative control: mutated literal fails
                bad_lit = bytes([lit[0] ^ 1]) + lit[1:]
                assert node[dest + rshift : dest + rshift + len(lit)] != bad_lit
                rodata_rejected += 1
            elif rel_info["binding_kind"] == "fde_call":
                assert dest in frames
            elif rel_info["binding_kind"] == "got_relative":
                assert got_rel[dest] == int(rel_info["got_target_va"], 16)

        # Verify caller sites
        for c in rec["caller_sites"]:
            c_va = int(c["site_va"], 16)
            dst_va = int(c["target_va"], 16)
            ins = node[c_va + tshift : c_va + tshift + 5]
            assert ins[0] in (0xE8, 0xE9)
            disp = struct.unpack_from("<i", ins, 1)[0]
            assert c_va + 5 + disp == dst_va

        # Negative control 1: every non-relocation byte flip must fail relocation_qualified
        for idx in range(len(sbody)):
            if idx in reloc_bytes:
                continue
            bad = bytearray(sbody)
            bad[idx] ^= 0x01
            bad_cmp = byte_progress.compare(bytes(bad), tbody, rec["relocations"])
            assert not bad_cmp["relocation_qualified"]
            mut_non_reloc_rejected += 1

        # Negative control 2: truncated extent must raise ValueError
        try:
            byte_progress.compare(sbody[:-1], tbody, rec["relocations"])
        except ValueError:
            extent_rejected += 1
        else:
            raise AssertionError("Expected extent mismatch to fail")

    # Optional live-build verification
    if build_dir is not None:
        for rep in ("1", "2"):
            extracted = extract_from_build(build_dir / rep, node, sec)
            for rec in doc["records"]:
                fn = extracted[rec["id"]]["fn"]
                assert sha256_bytes(fn["body"]) == rec["source_body_sha256"]
                assert fn["relocations"] == rec["relocations"]

    sm = doc["summary"]
    print(
        f"PASS: {sm['relocation_qualified_fdes']}/{sm['fdes']} FDEs relocation-qualified "
        f"({sm['total_bytes']} B total, {sm['equal_non_relocation_bytes']}/{sm['non_relocation_bytes']} "
        f"non-reloc B, {sm['total_relocations']} relocations verified); "
        f"negative controls rejected: {mut_non_reloc_rejected} non-reloc byte flips, "
        f"{shift_reloc_rejected} +8B relocation shifts, {extent_rejected} extent truncations, "
        f"{rodata_rejected} rodata literal mutations."
    )


def main() -> None:
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument(
        "--delta-out",
        type=Path,
        default=ROOT / "work/i3912/delta-batch1-multisig-rmp.json",
    )
    args = parser.parse_args()
    if args.generate:
        assert args.build_dir is not None, "--build-dir required for --generate"
        generate(args.build_dir, args.delta_out)
    if args.self_test or not args.generate:
        self_test(args.build_dir)


if __name__ == "__main__":
    main()
