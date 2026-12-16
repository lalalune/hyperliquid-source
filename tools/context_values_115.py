#!/usr/bin/env python3
"""Node #115: value decoders of struct Context fields tx_index, round, time,
prev_time and system_nonce.

Open PR #6663 (and the merged RE-009 context packet) show that the Context
map arms call 0x451c540 for `tx_index`, 0x4524ae0 for `round`, 0x3d4f3c0 for
both `time` and `prev_time`, and 0x421db60 for `system_nonce`. RE-009 leaves
"exact source-level option types" unresolved. This tool checks what these
calls decode:

1. 0x4524ae0, 0x421db60 and 0x3d4f3c0 are 3-instruction stubs. Each loads a
   name and its length and jumps to a newtype-struct reader:
   `Round` (5) -> 0x2f4f140, `SystemNonce` (11) -> 0x2f43af0,
   `Time` (4) -> 0x2f6ca60.
2. Each newtype reader first compares the name with the 10-byte MessagePack
   extension marker name `_ExtStruct` (two immediates). Only that name takes
   the extension path; the names above do not.
3. Round and SystemNonce then read the value through slot 0x64e2580
   (relocated to the integer reader 0x348e980, the same reader as the
   Context integer keys), and on tag 9 store one qword at result +8.
4. Time calls a second reader 0x2f6fa30 with the same name `Time` (4). That
   reader reads the value through slot 0x64dfec0 (relocated to 0x14b93c0)
   and on tag 9 stores 12 bytes at result +4..+0xf; the outer reader copies
   the same 12 bytes.
5. 0x451c540 (tx_index) has no name. A nil marker 0xc0 stores 0 at result +8
   and tag 9 without a read. Any other marker reads through slot 0x64dfeb0
   (relocated to 0x14b7aa0) and on tag 9 stores 1 at +8 and the value at
   +0x10. This is an option: nil is None, a value is Some.

The tool only compares fixed bytes at fixed addresses, branch and call
targets, RIP-relative references, relocations, function extents from
.eh_frame_hdr, and strings. The captured binary is not executed. objdump and
readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections, unwind_index

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-context-values-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

CTX = 0x30d1c60
INT_SLOT, INT_READER = 0x64e2580, 0x348e980
TIME_SLOT, TIME_READER = 0x64dfec0, 0x14b93c0
U64_SLOT, U64_READER = 0x64dfeb0, 0x14b7aa0
# Bytes from `cmp rcx,0xa` through `or rcx,rax`: length 10 and the two
# immediates "_ExtStru" and "ct" compared with the name.
EXT_CHECK = bytes.fromhex('4883f90a751d48b85f45787453747275483302'
                          '0fb74a084881f163740000' '4809c1')

# Context call site -> (field names, decoder)
CTX_CALLS = {
    0x30d2415: (('tx_index',), 0x451c540),
    0x30d22c5: (('round',), 0x4524ae0),
    0x30d250b: (('time',), 0x3d4f3c0),
    0x30d254b: (('prev_time',), 0x3d4f3c0),
    0x30d258b: (('system_nonce',), 0x421db60),
}
# stub -> (name address, name, newtype reader)
STUBS = {
    0x4524ae0: (0x7d3b21, b'Round', 0x2f4f140),
    0x421db60: (0x7c9469, b'SystemNonce', 0x2f43af0),
    0x3d4f3c0: (0x459f78, b'Time', 0x2f6ca60),
}
# newtype reader -> (ext check site, slot call site, slot, tag check site,
#                    tag check bytes, [(store site, bytes, meaning)])
READERS = {
    0x2f4f140: (0x2f4f148, 0x2f4f256, INT_SLOT, 0x2f4f265, '80f909',
                [(0x2f4f26a, '48894308', 'qword at +8'), (0x2f4f26e, 'c60309', 'tag 9')]),
    0x2f43af0: (0x2f43af8, 0x2f43c0b, INT_SLOT, 0x2f43c1b, '80f909',
                [(0x2f43c20, '48894308', 'qword at +8'), (0x2f43c24, 'c60309', 'tag 9')]),
    0x2f6fa30: (0x2f6fa40, 0x2f6fb80, TIME_SLOT, 0x2f6fb8a, '3c09',
                [(0x2f6fbaa, '89430c', 'dword at +0xc'), (0x2f6fbad, '48894b04', 'qword at +4'),
                 (0x2f6fbb1, 'c60309', 'tag 9')]),
}
# The outer Time reader calls the inner one with the same name.
TIME_OUTER = 0x2f6ca60
TIME_OUTER_EXT = 0x2f6ca68
TIME_NAME_LEA = 0x2f6ca8b
TIME_LEN = 0x2f6ca97
TIME_INNER_CALL = 0x2f6ca9c
TIME_INNER = 0x2f6fa30
TIME_OUTER_STORES = [(0x2f6caa6, '3c09', 'tag 9 test'), (0x2f6cabc, '894b0c', 'dword at +0xc'),
                     (0x2f6cabf, '48895304', 'qword at +4')]
# tx_index option reader
TX = 0x451c540
TX_PINS = {
    0x451c5c0: ('3cc0', 'fresh marker compared with nil 0xc0'),
    0x451c5c6: ('3cc0', 'marker compared with nil 0xc0'),
    0x451c5c8: ('750a', 'non-nil skips the None store'),
    0x451c5ca: ('48c7430800000000', 'None: 0 at +8'),
    0x451c5d2: ('eb2d', 'None joins the tag-9 store'),
    0x451c5ea: ('803c2409', 'read result compared with tag 9'),
    0x451c5f5: ('48c7430801000000', 'Some: 1 at +8'),
    0x451c5fd: ('48894310', 'Some: value at +0x10'),
    0x451c601: ('c60309', 'tag 9'),
}
TX_SLOT_CALL = 0x451c5e4
EXTENTS = {0x4524ae0: 0x20, 0x421db60: 0x20, 0x3d4f3c0: 0x20, 0x451c540: 0xf0,
           0x2f4f140: 0x2d0, 0x2f43af0: 0x300, 0x2f6ca60: 0x2f0, 0x2f6fa30: 0xa00}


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
    _exact_int(CTX, "ctx", 1 << 512, -(1 << 512))
    _exact_dict(CTX_CALLS, "ctx calls")
    _exact_pinned(CTX_CALLS, "ctx calls")
    _exact_dict(EXTENTS, "extents")
    _exact_pinned(EXTENTS, "extents")
    _exact_bytes(EXT_CHECK, "ext check")
    _exact_int(INT_READER, "int reader", 1 << 512, -(1 << 512))
    _exact_int(INT_SLOT, "int slot", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_dict(READERS, "readers")
    _exact_pinned(READERS, "readers")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(STUBS, "stubs")
    _exact_pinned(STUBS, "stubs")
    _exact_path(TARGET, "target")
    _exact_int(TIME_INNER, "time inner", 1 << 512, -(1 << 512))
    _exact_int(TIME_INNER_CALL, "time inner call", 1 << 512, -(1 << 512))
    _exact_int(TIME_LEN, "time len", 1 << 512, -(1 << 512))
    _exact_int(TIME_NAME_LEA, "time name lea", 1 << 512, -(1 << 512))
    _exact_int(TIME_OUTER, "time outer", 1 << 512, -(1 << 512))
    _exact_int(TIME_OUTER_EXT, "time outer ext", 1 << 512, -(1 << 512))
    _exact_list(TIME_OUTER_STORES, "time outer stores")
    _exact_pinned(TIME_OUTER_STORES, "time outer stores")
    _exact_int(TIME_READER, "time reader", 1 << 512, -(1 << 512))
    _exact_int(TIME_SLOT, "time slot", 1 << 512, -(1 << 512))
    _exact_int(TX, "tx", 1 << 512, -(1 << 512))
    _exact_dict(TX_PINS, "tx pins")
    _exact_pinned(TX_PINS, "tx pins")
    _exact_int(TX_SLOT_CALL, "tx slot call", 1 << 512, -(1 << 512))
    _exact_int(U64_READER, "u64 reader", 1 << 512, -(1 << 512))
    _exact_int(U64_SLOT, "u64 slot", 1 << 512, -(1 << 512))

def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rel_target(data, va, length):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    return va + length + struct.unpack('<i', read_va(data, va + length - 4, 4))[0]


def relocation(data, slot):
    _exact_image_data(data, "data")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    rela = [s for s in sections(data) if s['name'] == '.rela.dyn']
    if len(rela) != 1 or rela[0]['size'] % 24:
        raise ValueError('invalid relocation table')
    hits = []
    for off in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if where == slot:
            hits.append((info, addend))
    if len(hits) != 1 or hits[0][0] != 8:
        raise ValueError(f'slot {slot:#x} has no single relative relocation')
    return hits[0][1]


def pin(data, va, want, meaning):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(want, "want")
    _exact_str(meaning, "meaning")
    raw = bytes.fromhex(want)
    if read_va(data, va, len(raw)) != raw:
        raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def jump(data, site, op, length, target):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_str(op, "op")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
        raise ValueError(f'branch at {site:#x} is not to {target:#x}')


def short_jump(data, site, op, target):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(op, "op", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    raw = read_va(data, site, 2)
    if raw[0] != op or site + 2 + struct.unpack('<b', raw[1:2])[0] != target:
        raise ValueError(f'branch at {site:#x} is not to {target:#x}')


def slot_call(data, site, slot):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    if read_va(data, site, 2) != b'\xff\x15' or rel_target(data, site, 6) != slot:
        raise ValueError(f'call at {site:#x} is not through slot {slot:#x}')


def slot_calls_in(data, start, size, slot):
    _exact_image_data(data, "data")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    code = read_va(data, start, size)
    return [start + i for i in range(len(code) - 5)
            if code[i:i + 2] == b'\xff\x15'
            and start + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == slot]


def lea(data, site, target):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != target:
        raise ValueError(f'lea at {site:#x} is not to {target:#x}')


def text(data, va, want):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_image_data(want, "want")
    if read_va(data, va, len(want)) != want:
        raise ValueError(f'string at {va:#x} is not {want!r}')


def ext_check(data, site):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    if read_va(data, site, len(EXT_CHECK)) != EXT_CHECK:
        raise ValueError(f'no _ExtStruct name check at {site:#x}')


def extents(data):
    _exact_image_data(data, "data")
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    out = {}
    for func, want in EXTENTS.items():
        i = bisect.bisect_left(starts, func)
        if i == len(starts) or starts[i] != func:
            raise ValueError(f'no unwind entry starts at {func:#x}')
        size = entries[i]['next_index_upper_bound'] - func
        if size != want:
            raise ValueError(f'extent of {func:#x} is {size:#x}, not {want:#x}')
        out[hex(func)] = hex(size)
    return out


def context_calls(data):
    _exact_image_data(data, "data")
    out = {}
    for site, (names, target) in CTX_CALLS.items():
        if not CTX <= site < CTX + 0x2290:
            raise ValueError(f'site {site:#x} is outside the Context decoder')
        jump(data, site, 'e8', 5, target)
        out[hex(site)] = {'fields': list(names), 'decoder': hex(target)}
    return out


def stubs(data):
    _exact_image_data(data, "data")
    out = {}
    for stub, (name_va, name, reader) in STUBS.items():
        lea(data, stub, name_va)
        text(data, name_va, name)
        if read_va(data, stub + 7, 5) != b'\xb9' + struct.pack('<I', len(name)):
            raise ValueError(f'stub {stub:#x} does not pass length {len(name)}')
        jump(data, stub + 12, 'e9', 5, reader)
        out[hex(stub)] = {'name': name.decode(), 'length': len(name), 'reader': hex(reader)}
    return out


def readers(data):
    _exact_image_data(data, "data")
    for slot, reader in ((INT_SLOT, INT_READER), (TIME_SLOT, TIME_READER), (U64_SLOT, U64_READER)):
        if relocation(data, slot) != reader:
            raise ValueError(f'slot {slot:#x} is not relocated to {reader:#x}')
    out = {}
    for func, (esite, csite, slot, tsite, tbytes, stores) in READERS.items():
        ext_check(data, esite)
        slot_call(data, csite, slot)
        found = slot_calls_in(data, func, EXTENTS[func], slot)
        if found != [csite]:
            raise ValueError(f'reader {func:#x} calls slot {slot:#x} at {[hex(x) for x in found]}')
        if not csite < tsite < stores[0][0]:
            raise ValueError(f'tag test {tsite:#x} is not between the call and the stores')
        pin(data, tsite, tbytes, 'tag 9 test')
        for site, want, meaning in stores:
            pin(data, site, want, meaning)
        out[hex(func)] = {'slot': hex(slot), 'relocated_to': hex(relocation(data, slot)),
                          'call': hex(csite), 'stores': [m for _, _, m in stores]}
    # outer Time reader
    ext_check(data, TIME_OUTER_EXT)
    lea(data, TIME_NAME_LEA, STUBS[0x3d4f3c0][0])
    if read_va(data, TIME_LEN, 5) != b'\xb9\x04\x00\x00\x00':
        raise ValueError(f'outer Time reader does not pass length 4 at {TIME_LEN:#x}')
    jump(data, TIME_INNER_CALL, 'e8', 5, TIME_INNER)
    for site, want, meaning in TIME_OUTER_STORES:
        pin(data, site, want, meaning)
    out[hex(TIME_OUTER)] = {'calls': hex(TIME_INNER), 'name': 'Time',
                            'stores': [m for _, _, m in TIME_OUTER_STORES]}
    return out


def tx_index(data):
    _exact_image_data(data, "data")
    for va, (want, meaning) in TX_PINS.items():
        pin(data, va, want, meaning)
    short_jump(data, 0x451c5c8, 0x75, 0x451c5d4)
    short_jump(data, 0x451c5d2, 0xeb, 0x451c601)
    slot_call(data, TX_SLOT_CALL, U64_SLOT)
    found = slot_calls_in(data, TX, EXTENTS[TX], U64_SLOT)
    if found != [TX_SLOT_CALL]:
        raise ValueError(f'tx_index reader calls slot {U64_SLOT:#x} at {[hex(x) for x in found]}')
    if lea_names(data, TX, EXTENTS[TX]):
        raise ValueError('tx_index reader loads a newtype name')
    return {'nil': 'None (0 at +8), tag 9, no read',
            'other': f'slot {U64_SLOT:#x} -> {U64_READER:#x}; Some (1 at +8, value at +0x10)'}


def lea_names(data, start, size):
    """RIP-relative lea in a range that targets one of the stub names."""
    _exact_image_data(data, "data")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    code = read_va(data, start, size)
    names = {v[0] for v in STUBS.values()}
    return [start + i for i in range(len(code) - 6)
            if code[i] in (0x48, 0x4c) and code[i + 1] == 0x8d and code[i + 2] & 0xc7 == 0x05
            and start + i + 7 + struct.unpack_from('<i', code, i + 3)[0] in names]


def bind(data):
    _exact_image_data(data, "data")
    _exact_tables()
    result = {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'context_calls': context_calls(data),
        'stubs': stubs(data),
        'newtype_readers': readers(data),
        'tx_index': tx_index(data),
        'extents': extents(data),
    }
    result['fields'] = {
        'tx_index': 'option: nil -> None; else u64 slot 0x64dfeb0 -> 0x14b7aa0',
        'round': 'newtype Round: integer slot 0x64e2580 -> 0x348e980',
        'time': 'newtype Time: slot 0x64dfec0 -> 0x14b93c0, 12 bytes',
        'prev_time': 'newtype Time: slot 0x64dfec0 -> 0x14b93c0, 12 bytes',
        'system_nonce': 'newtype SystemNonce: integer slot 0x64e2580 -> 0x348e980',
    }
    result['gates_changed'] = False
    return result


def render(result):
    _exact_dict(result, "result")
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    result = bind(binary.read_bytes())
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
    print(f"fields={','.join(result['fields'])} stubs={len(result['stubs'])}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
