#!/usr/bin/env python3
"""Bind the node #115 periodic abci state paths and the blocking wrapper (33rd stage).

Continues the linked abci state step 0x5485f80 (open PR #5999). That step reads
the height at [[rsi]+0x28], builds two paths with 0x38d8240 (slot 0x64e4f30),
builds an abci_state path with 0x5942870, and calls 0x4e45a30 with edx = 1.
This tool binds:

1. 0x38d8240: date = now (0x1629690 via slot 0x64e0990) converted by 0x1629fb0
   (slot 0x64e0ab8, edx = 0); a zero date panics with the 43-byte message
   "Local time out of range for `NaiveDateTime`" (Location 0x63fc160, chrono
   datetime/mod.rs 579:14). It returns two Strings:
   +0x0  from 0x38d8100 (slot 0x64e9568): {root}/data/periodic_abci_states then
         template 0x432d1a "{}/{}/{}.rmp" with (dir, date, height);
   +0x18 {root}/data/periodic_abci_state_statuses then template 0x440e47
         "{}/{}/{}" with (dir, date, height).
   The date is displayed by 0x150ce90 with the 6-byte chrono format "%Y%m%d"
   (0x465bc9); the height by 0x1689420 (slot 0x64e0a98).
2. 0x5942870: extension "rmp" (0x9382b9, 3 bytes) only when the name is the
   10 bytes "abci_state", else "json" (0x459f60, 4 bytes); file = "{}.{}"
   (0x43d024); path = "{}/hyperliquid_data/{}" (0x44f615) with the root.
3. 0x4e45a30: edx == 0 calls 0x4e363c0 directly; otherwise it first calls
   0x5aa1020 (Location base/src/u.rs:531:9) and runs 0x4e363c0 between
   thread-local runtime context changes whose panics name the vendored
   tokio/src/runtime/context/runtime_mt.rs (28:9 and 17:17).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (SHA256, RELATIVE, TARGET, direct_calls, fixed, frame, read_va,
                                 relative_relocations, rip_target, text)

PACKET = ROOT / 'research/work-items/RE-008-periodic-state-path-115'

STEP, PATHS, RMP_PATH, STATE_PATH, WRAPPER, INNER = 0x5485f80, 0x38d8240, 0x38d8100, 0x5942870, 0x4e45a30, 0x4e363c0
DATE_FMT, BLOCKING = 0x150ce90, 0x5aa1020

FIXED = {
    # 0x5485f80: height, paths, abci_state path, wrapper with edx = 1
    0x5485faa: '488b7028',              # mov rsi, [rax+0x28]           (height)
    0x5485fbb: 'ff156fef0501',          # call [slot 0x64e4f30]         (0x38d8240)
    0x5486000: 'e86bc84b00',            # call 0x5942870
    0x5486046: 'ba01000000',            # mov edx, 1
    0x548604b: 'e8e0f99bff',            # call 0x4e45a30
    # 0x38d8240: date, zero check, height string
    0x38d8274: 'ff153e88c002',          # call [slot 0x64e0ab8]         (date of now)
    0x38d827a: '8b542408',              # mov edx, [rsp+8]
    0x38d827e: '85d2',                  # test edx, edx
    0x38d8280: '0f8408010000',          # je 0x38d838e                  (panic)
    0x38d828f: '4c89fe',                # mov rsi, r15                  (height)
    0x38d8292: 'ff15d012c102',          # call [slot 0x64e9568]         (0x38d8100)
    0x38d839c: 'be2b000000',            # mov esi, 43
    # 0x38d8240 second format: (dir, date, height)
    0x38d8306: '488b055b88c002',        # mov rax, [slot 0x64e0b68]     (date Display)
    0x38d831c: '488b057587c002',        # mov rax, [slot 0x64e0a98]     (u64 Display)
    # 0x5942870: name == "abci_state" -> rmp, else json
    0x594288d: '48837e080a',            # cmp qword [rsi+8], 10
    0x5942892: '7576',                  # jne 0x594290a                 (json)
    0x5942897: '48b9616263695f737461', # movabs rcx, "abci_sta"
    0x59428a8: '4881f274650000',        # xor rdx, "te"
    0x59428c2: '480f44ca',              # cmove rcx, rdx                (rmp)
    0x59428c9: '4883c003',              # add rax, 3                    (len 3 or 4)
    0x594290a: 'b804000000',            # mov eax, 4
    # 0x150ce90: chrono format items "%Y%m%d"
    0x150cebe: '48c744243806000000',    # mov qword [rsp+0x38], 6
    # 0x4e45a30: flag test
    0x4e45a3f: '85d2',                  # test edx, edx
    0x4e45a41: '747b',                  # je 0x4e45abe                  (direct)
    0x4e45ac9: 'e8f208ffff',            # call 0x4e363c0
}
REFERENCES = (
    (0x5485fee, b'\x48\x8d\x35', 7, 0x64aa220),    # &"abci_state"
    (0x38d82c0, b'\x48\x8d\x05', 7, 0x646ea00),    # &"periodic_abci_state_statuses"
    (0x38d82d8, b'\x48\x8d\x35', 7, 0x448b77),     # "{}/data/{}"
    (0x38d8328, b'\x48\x8d\x35', 7, 0x440e47),     # "{}/{}/{}"
    (0x38d838e, b'\x48\x8d\x3d', 7, 0x465ab7),     # NaiveDateTime message
    (0x38d8395, b'\x48\x8d\x15', 7, 0x63fc160),    # chrono Location
    (0x38d813f, b'\x48\x8d\x05', 7, 0x646e9f0),    # &"periodic_abci_states"
    (0x38d81ab, b'\x48\x8d\x35', 7, 0x432d1a),     # "{}/{}/{}.rmp"
    (0x59428b4, b'\x48\x8d\x15', 7, 0x9382b9),     # "rmp"
    (0x59428bb, b'\x48\x8d\x0d', 7, 0x459f60),     # "json"
    (0x594290f, b'\x48\x8d\x0d', 7, 0x459f60),     # "json"
    (0x594293f, b'\x48\x8d\x35', 7, 0x43d024),     # "{}.{}"
    (0x5942979, b'\x48\x8d\x35', 7, 0x44f615),     # "{}/hyperliquid_data/{}"
    (0x150ceb2, b'\x48\x8d\x05', 7, 0x465bc9),     # "%Y%m%d"
    (0x4e45a50, b'\x48\x8d\x15', 7, 0x649db00),    # base/src/u.rs:531:9
    (0x4e45bdc, b'\x48\x8d\x15', 7, 0x649fc78),    # runtime_mt.rs:28:9
    (0x4e45bf1, b'\x48\x8d\x15', 7, 0x64c5bc0),    # runtime_mt.rs:17:17
)
RELOCATIONS = {
    0x64e4f30: PATHS, 0x64e9568: RMP_PATH, 0x64e0990: 0x1629690, 0x64e0ab8: 0x1629fb0,
    0x64e0b68: DATE_FMT, 0x64e0a98: 0x1689420, 0x64aa220: 0x929ae3, 0x646ea00: 0x7a1586,
    0x646e9f0: 0x7a1572, 0x63fc160: 0x448b23, 0x649db00: 0x442e9e, 0x649fc78: 0x43499d,
    0x64c5bc0: 0x43499d,
}
STRINGS = {
    0x929ae3: b'abci_state', 0x7a1586: b'periodic_abci_state_statuses', 0x7a1572: b'periodic_abci_states',
    0x448b77: b'\xc0\x06/data/\xc0\x00', 0x440e47: b'\xc0\x01/\xc0\x01/\xc0\x00',
    0x432d1a: b'\xc0\x01/\xc0\x01/\xc0\x04.rmp', 0x43d024: b'\xc0\x01.\xc0\x00',
    0x44f615: b'\xc0\x12/hyperliquid_data/\xc0\x00', 0x9382b9: b'rmp', 0x459f60: b'json',
    0x465bc9: b'%Y%m%d', 0x465ab7: b'Local time out of range for `NaiveDateTime`',
    0x442e9e: b'base/src/u.rs', 0x43499d: b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/runtime/context/runtime_mt.rs',
}
LOCATIONS = {  # va: (file string, length, line, column)
    0x649db00: (0x442e9e, 13, 531, 9),
    0x649fc78: (0x43499d, 77, 28, 9),
    0x64c5bc0: (0x43499d, 77, 17, 17),
    0x63fc160: (0x448b23, 64, 579, 14),
}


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
    _exact_int(BLOCKING, "blocking", 1 << 64, -(1 << 63))
    _exact_int(DATE_FMT, "date fmt", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(INNER, "inner", 1 << 64, -(1 << 63))
    _exact_dict(LOCATIONS, "locations")
    _exact_pinned(LOCATIONS, "locations")
    _exact_path(PACKET, "packet")
    _exact_int(PATHS, "paths", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_int(RMP_PATH, "rmp path", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(STATE_PATH, "state path", 1 << 64, -(1 << 63))
    _exact_int(STEP, "step", 1 << 64, -(1 << 63))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_int(WRAPPER, "wrapper", 1 << 64, -(1 << 63))

def slot_calls(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot", 1 << 128, -(1 << 128))
    base, code = text(data)
    return [base + m.start() for m in re.finditer(rb'\xff\x15', code)
            if m.start() + 6 <= len(code)
            and base + m.start() + 6 + struct.unpack_from('<i', code, m.start() + 2)[0] == slot]


def str_name(data, rel, ref):
    _exact_data(data)
    _exact_rel(rel)
    _exact_int(ref, "ref", 1 << 128, -(1 << 128))
    ptr = rel[ref]
    length = struct.unpack('<Q', read_va(data, ref + 8, 8))[0]
    return read_va(data, ptr, length)


def bind(data, fdes):
    _exact_data(data)
    _exact_list(fdes, "fdes")
    for _f in fdes:
        _exact_dict(_f, "fde")
        _exact_int(_f.get("start"), "fde start", 1 << 128, -(1 << 128))
        _exact_int(_f.get("end"), "fde end", 1 << 128, -(1 << 128))
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    for va, expect in STRINGS.items():
        if read_va(data, va, len(expect)) != expect:
            raise ValueError(f'string at {va:#x} changed')
    for va, (file_va, length, line, col) in LOCATIONS.items():
        raw = read_va(data, va, 24)
        _, flen, fline, fcol = struct.unpack('<QQII', raw)
        if (rel.get(va), flen, fline, fcol) != (file_va, length, line, col):
            raise ValueError(f'Location at {va:#x} changed')
    names = {va: str_name(data, rel, ref).decode() for va, ref in ((0x5485fee, 0x64aa220),
                                                                   (0x38d82c0, 0x646ea00),
                                                                   (0x38d813f, 0x646e9f0))}
    if names[0x5485fee] != 'abci_state' or names[0x38d82c0] != 'periodic_abci_state_statuses' \
            or names[0x38d813f] != 'periodic_abci_states':
        raise ValueError('path names changed')
    census = {
        '0x38d8240 via slot 0x64e4f30': len(slot_calls(data, 0x64e4f30)),
        '0x38d8100 via slot 0x64e9568': len(slot_calls(data, 0x64e9568)),
        '0x5942870 direct': [hex(v) for v in direct_calls(data, STATE_PATH)],
        '0x4e45a30 direct': [hex(v) for v in direct_calls(data, WRAPPER)],
        '0x4e363c0 direct': [hex(v) for v in direct_calls(data, INNER)],
    }
    if census['0x4e45a30 direct'] != ['0x548604b'] or census['0x4e363c0 direct'] != ['0x4e45ac9', '0x4e45b69']:
        raise ValueError('wrapper call census changed')
    extents = {hex(a): hex(frame(fdes, a)) for a in (STEP, PATHS, RMP_PATH, STATE_PATH, WRAPPER, INNER)}
    for a, start in extents.items():
        if a != start:
            raise ValueError(f'{a} is not an FDE start')

    def ext(name):
        return 'rmp' if name == 'abci_state' else 'json'

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'fde_starts': sorted(extents),
        'periodic_paths': {
            'builder': hex(PATHS) + ' (slot 0x64e4f30)',
            'date': 'now via slot 0x64e0990 -> 0x1629690; date via slot 0x64e0ab8 -> 0x1629fb0 (edx 0); '
                    'zero -> panic "Local time out of range for `NaiveDateTime`" (chrono datetime/mod.rs:579:14)',
            'date_format': '0x150ce90 chrono items "%Y%m%d" (6 bytes at 0x465bc9)',
            'height_format': 'slot 0x64e0a98 -> 0x1689420',
            'result_plus_0x0': '{root}/data/periodic_abci_states/{%Y%m%d}/{height}.rmp (0x38d8100, slot 0x64e9568)',
            'result_plus_0x18': '{root}/data/periodic_abci_state_statuses/{%Y%m%d}/{height}',
        },
        'state_path': {
            'builder': hex(STATE_PATH),
            'rule': 'name length 10 and bytes "abci_state" -> rmp (3 bytes); else json (4 bytes)',
            'file': '{name}.{ext} (0x43d024)',
            'path': '{root}/hyperliquid_data/{file} (0x44f615)',
            'from_step': 'abci_state -> {root}/hyperliquid_data/abci_state.' + ext('abci_state'),
            'samples': {n: ext(n) for n in ('abci_state', 'abci_states', 'visor_abci_state', '')},
        },
        'wrapper': {
            'fn': hex(WRAPPER),
            'flag_0': 'call 0x4e363c0 directly (0x4e45a41 je)',
            'flag_nonzero': 'call 0x5aa1020 (base/src/u.rs:531:9), then run 0x4e363c0 between thread-local '
                            'runtime context changes; panic Locations name tokio runtime/context/runtime_mt.rs '
                            '(28:9, 17:17)',
            'step_passes': 'edx = 1 (0x5486046)',
        },
        'census': census,
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_result(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('state_path:', result['state_path']['from_step'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
