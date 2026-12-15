#!/usr/bin/env python3
"""Pin the node #115 owned-db open budget at 0x4524660.

The body looks up one byte key, then passes a cache-size argument and three
fixed immediates to relocated RocksDB option setters. A clear flag bit selects
0x800<<20. The already mapped sibling at 0x57c6530 selects 0x4000<<20. This
tool authenticates the capture and checks those bytes. It does not execute the
capture or open a database.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections, unwind_index

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
START = 0x4524660
SIZE = 0x47B
END = START + SIZE
BODY_SHA = "dc1e605f41e2852c1abf20beae609aadff947c84de7f227e46481758a04760bf"
DB_OPTIONS = b"/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb/src/db_options.rs"

ANCHORS = (
    (0x4524671, "488b4618", "root pointer load changed"),
    (0x4524678, "0f8471030000", "null-root branch changed"),
    (0x4524687, "488b4e20", "height load changed"),
    (0x452468e, "440fb74062", "key count load changed"),
    (0x45246aa, "440fb6543865", "key byte load changed"),
    (0x45246e3, "4883e901", "height decrement changed"),
    (0x45246e7, "0f8202030000", "height borrow branch changed"),
    (0x45246ed, "488b44f870", "child pointer load changed"),
    (0x45246f4, "4c8b64f808", "selected value load changed"),
    (0x45246f9, "f049ff0424", "selected refcount increment changed"),
    (0x45246fe, "0f8ee9020000", "refcount failure branch changed"),
    (0x452470c, "e8af52f4ff", "db_home guard call changed"),
    (0x4524711, "4c89642418", "guard result is no longer ignored"),
    (0x4524732, "4180e601", "flag mask changed"),
    (0x4524739, "48c1e836", "high-bit shift changed"),
    (0x4524740, "49c1e70a", "pre-scale shift changed"),
    (0x4524747, "bf00080000", "cache immediate changed"),
    (0x4524753, "48c1e82c", "saturation shift changed"),
    (0x452476b, "48c1e714", "final scale shift changed"),
    (0x45247f2, "be00400000", "block size immediate changed"),
    (0x4524823, "be01000000", "options flag immediate changed"),
    (0x452482e, "be00000008", "companion immediate changed"),
    (0x452486b, "498b542418", "selected path pointer load changed"),
    (0x4524870, "498b4c2420", "selected path length load changed"),
    (0x4524882, "e889a483ff", "open call changed"),
    (0x4524887, "31c0", "niche compare input changed"),
    (0x4524889, "483b442468", "niche compare address changed"),
    (0x452488e, "0f80ea000000", "error niche branch changed"),
    (0x45248c9, "4c896350", "selected pointer publish changed"),
    (0x45249c6, "48c7c7ffffffff", "saturated budget changed"),
    (0x37BEFDE, "0fb65f10", "caller argument changed"),
    (0x37BEFE9, "80fb030f84dd000000", "caller mode compare changed"),
    (0x37BEFFD, "488b08", "caller argument changed"),
    (0x37BF000, "4c8b4008", "caller argument changed"),
    (0x37BF004, "0fb6d3", "caller argument changed"),
    (0x37BF00C, "e84f56d600", "direct call changed"),
    (0x4469b5d, "488d3d9140fefb", "db_home rejection literal changed"),
    (0x57c661b, "bf00400000", "sibling default changed"),
)

LOCATIONS = (
    (0x646E320, 0x44F3DB, b"db/src/owned_db_home.rs", 72, 37),
    (0x648F260, 0x43D17D, b"db/src/rocks_db.rs", 58, 49),
    (0x64C0F00, 0x43F772, DB_OPTIONS, 3065, 13),
    (0x64C0F30, 0x43F772, DB_OPTIONS, 56, 86),
    (0x64C0F48, 0x43F772, DB_OPTIONS, 650, 9),
)

SLOTS = (
    (0x64EAB28, 0x5D34B20, "block-based options"),
    (0x64EAB30, 0x5D35250, "cache-size builder"),
    (0x64EAB38, 0x5D35AE0, "attach cache budget"),
    (0x64EAB40, 0x5D34C40, "block size"),
    (0x64E6C58, 0x5D35660, "options"),
    (0x64E7378, 0x5D34C50, "options flag"),
    (0x64EAB48, 0x5D34C60, "companion bytes"),
    (0x64EAB50, 0x5D356E0, "attach block options"),
    (0x64DF480, 0x6355830, "box allocation"),
    (0x64DF770, 0x1680BD0, "missing-key panic"),
    (0x64E0D10, 0x5C75B60, "options panic"),
    (0x64DF6A0, 0x1680C30, "unwrap formatter"),
    (0x64DF830, 0x1680C10, "budget-builder panic"),
)

LITERALS = (
    (0x7A0590, b"no entry found for key"),
    (0x944435, b"Could not create RocksDB block based options"),
    (0x4578E0, b"Could not create RocksDB options"),
    (0x7D3CA8, b"called `Result::unwrap()` on an `Err` value"),
    (0x44DBF5, b"$db_home contains db_bundle in path: "),
)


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
    _exact_tuple(ANCHORS, "anchors")
    _exact_pinned(ANCHORS, "anchors")
    _exact_str(BODY_SHA, "body sha")
    _exact_bytes(DB_OPTIONS, "db options")
    _exact_int(END, "end", 1 << 64, -(1 << 63))
    _exact_path(IMAGE, "image")
    _exact_tuple(LITERALS, "literals")
    _exact_pinned(LITERALS, "literals")
    _exact_tuple(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_path(ROOT, "root")
    _exact_int(SIZE, "size", 1 << 64, -(1 << 63))
    _exact_tuple(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_int(START, "start", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA, "target sha")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def authenticate(data):
    _exact_data(data)
    _exact_tables()
    if len(data) != TARGET_SIZE or hashlib.sha256(data).hexdigest() != TARGET_SHA:
        raise ValueError("digest mismatch")


def load_image(path=IMAGE):
    _exact_path(path, "path")
    _exact_tables()
    data = Path(path).read_bytes()
    authenticate(data)
    return data


def _section_map(data):
    _exact_data(data)
    rows = sections(data)
    if len({row["name"] for row in rows}) != len(rows):
        raise ValueError("duplicate section name")
    return rows


def read_va(data, rows, va, size):
    _exact_data(data)
    _exact_secs_any(rows, "rows")
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    matches = [row for row in rows
               if row["type"] != 8 and row["address"] <= va < row["address"] + row["size"]]
    if len(matches) != 1:
        raise ValueError(f"virtual address is not in one loaded section: {va:#x}")
    row = matches[0]
    if va + size > row["address"] + row["size"]:
        raise ValueError(f"read crosses a section: {va:#x}")
    offset = row["offset"] + (va - row["address"])
    return data[offset:offset + size], row["name"]


def _relatives(data, rows):
    _exact_data(data)
    _exact_secs_any(rows, "rows")
    section = next(row for row in rows if row["name"] == ".rela.dyn")
    if section["size"] % 24:
        raise ValueError("truncated relocation section")
    found = {}
    for index in range(0, section["size"], 24):
        offset, info, addend = struct.unpack_from("<QQq", data, section["offset"] + index)
        if info & 0xFFFFFFFF == 8:
            if offset in found:
                raise ValueError(f"duplicate relative relocation: {offset:#x}")
            found[offset] = addend
    return found


def _text(data, rows):
    _exact_data(data)
    _exact_secs_any(rows, "rows")
    section = next(row for row in rows if row["name"] == ".text")
    return data[section["offset"]:section["offset"] + section["size"]], section["address"]


def _direct_calls(text, base, target):
    _exact_bytes(text, "text")
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    _exact_int(target, "target", 1 << 128, -(1 << 128))
    found = []
    index = 0
    while True:
        at = text.find(b"\xe8", index)
        if at < 0 or at + 5 > len(text):
            break
        displacement = struct.unpack_from("<i", text, at + 1)[0]
        source = base + at
        if source + 5 + displacement == target:
            found.append(source)
        index = at + 1
    return found


def _fde(data, rows, start):
    _exact_data(data)
    _exact_secs_any(rows, "rows")
    _exact_int(start, "start", 1 << 128, -(1 << 128))
    _sections, entries = unwind_index(data)
    matches = [row for row in entries if row["start"] == start]
    if len(matches) != 1:
        raise ValueError("fde extent changed")
    entry = matches[0]
    header, _ = read_va(data, rows, entry["fde"], 16)
    relative, extent = struct.unpack_from("<iI", header, 8)
    begin = entry["fde"] + 8 + relative
    if begin != start or extent != SIZE or begin + extent != END:
        raise ValueError("fde extent changed")
    if entry["next_index_upper_bound"] <= END:
        raise ValueError("fde extent changed")
    return entry


def inspect(data, *, authenticated=True):
    """Return the pinned record, or raise ValueError on the first mismatch."""
    _exact_data(data)
    _exact_bool(authenticated, "authenticated")
    _exact_tables()
    if authenticated:
        authenticate(data)
    elif len(data) != TARGET_SIZE:
        raise ValueError("truncated image")
    rows = _section_map(data)
    for va, expected, message in ANCHORS:
        got, _ = read_va(data, rows, va, len(expected) // 2)
        if got.hex() != expected:
            raise ValueError(message)
    body, section = read_va(data, rows, START, SIZE)
    if section != ".text" or hashlib.sha256(body).hexdigest() != BODY_SHA:
        raise ValueError("body digest changed")
    gap, _ = read_va(data, rows, END, 5)
    if gap != b"\xcc" * 5:
        raise ValueError("body digest changed")
    for va, literal in LITERALS:
        got, name = read_va(data, rows, va, len(literal))
        if name != ".rodata" or got != literal:
            raise ValueError("literal changed")
    relatives = _relatives(data, rows)
    locations = []
    for slot, addend, path, line, column in LOCATIONS:
        if relatives.get(slot) != addend:
            raise ValueError("location changed")
        raw, _ = read_va(data, rows, slot, 24)
        pointer, length, got_line, got_column = struct.unpack_from("<QQII", raw)
        text, _ = read_va(data, rows, addend, len(path))
        if pointer != 0 or length != len(path) or (got_line, got_column) != (line, column) or text != path:
            raise ValueError("location changed")
        locations.append({"slot": hex(slot), "file": path.decode(), "line": line, "column": column})
    slots = []
    for slot, addend, role in SLOTS:
        if relatives.get(slot) != addend:
            raise ValueError("slot addend changed")
        slots.append({"slot": hex(slot), "addend": hex(addend), "role": role})
    text, base = _text(data, rows)
    callers = _direct_calls(text, base, START)
    if callers != [0x37BF00C]:
        raise ValueError("direct call changed")
    home_raw = next(raw for va, raw, _message in ANCHORS if va == 0x452470C)
    home = 0x452470C + 5 + struct.unpack_from("<i", bytes.fromhex(home_raw), 1)[0]
    opened = 0x4524882 + 5 + struct.unpack_from("<i", bytes.fromhex("e889a483ff"), 1)[0]
    if home != 0x44699C0 or opened != 0x3D5ED10:
        raise ValueError("open call changed")
    entry = _fde(data, rows, START)
    caller = next(row for row in unwind_index(data)[1] if row["start"] <= 0x37BF00C < row["next_index_upper_bound"])
    return {
        "artifact": "node115",
        "sha256": TARGET_SHA,
        "body": {"start": hex(START), "end": hex(END), "size": SIZE, "sha256": BODY_SHA},
        "fde": hex(entry["fde"]),
        "next_unwind_start": hex(entry["next_index_upper_bound"]),
        "direct_caller": {"site": "0x37bf00c", "function_start": hex(caller["start"]), "skip_byte": 3},
        "cache_default": "0x800<<20",
        "sibling_default": {"site": "0x57c661b", "immediate": "0x4000"},
        "block_size": "0x4000",
        "options_flag": 1,
        "companion_bytes": "0x8000000",
        "error_niche": "0x8000000000000000",
        "calls": {"db_home_guard": hex(home), "open": hex(opened)},
        "locations": locations,
        "slots": slots,
        "literals": [literal.decode() for _, literal in LITERALS],
        "gates_changed": False,
        "target_executed": False,
    }


def produce(path=IMAGE):
    _exact_path(path, "path")
    _exact_tables()
    return inspect(load_image(path))


def main():
    _exact_tables()
    record = produce()
    json.dump(record, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, struct.error) as error:
        print(f"owned_db_open_budget_115: {error}", file=sys.stderr)
        raise SystemExit(1)
