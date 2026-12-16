#!/usr/bin/env python3
"""Pin the RE-015 map insert 0x474b620 in node 115.

Question (carried by the insert-helper packet
RE-015-node115-insert-helper): the map insert 0x474b620
(1,085 bytes) is called by the insert helper 0x4741960 with
&S+0x20, a {len, ptr, len} key descriptor and a 0x40-byte S
value block -- how does it mutate the map words at
S+0x20..0x40?  How does it grow the table, where inside a
0x58-byte bucket does it write the key record and the value,
and what distinguishes the result-dword-6 variant from the
variant that hands back a displaced record?

The packet pins: (1) the whole-.text direct-call census for
0x474b620 is exactly one site, the insert helper's call at
0x4742025; the helper passes rdi = a 0x48-byte out scratch
(also the return value), rsi = the map at S+0x20,
rdx = the key descriptor {len +0x00, ptr +0x08, len +0x10},
rcx = a pointer to the 0x40-byte new value; the helper tests
the result dword at out+0x00 against 6; (2) the key bytes are
hashed with the same FNV-1a the helper's probe uses (basis
0xcbf29ce484222325, prime 0x100000001b3, a final 0xff byte
folded in; an empty key uses the constant 0xaf64724c8602eb6e,
exactly that hash of [0xff]); the control-byte pattern is the
hash's top 7 bits (hash >> 0x39); (3) before probing, when
the map word at +0x10 (growth left) is 0, the body grows the
table through slot 0x64eaf78 -> 0x4742aa0 (boundary) called
with (map, 1, map+0x20, 1) and re-reads the control pointer
and mask; (4) the probe walks 16-byte control groups
(hashbrown-style, triangular group steps); buckets are the
0x58-byte records located before the control bytes,
bucket(i) = ctrl - (i+1)*0x58, with the key record at
+0x00..0x18 ({word0 = len, ptr at +0x08, len at +0x10}) and
the 0x40-byte value at +0x18..0x58; a candidate is a hit
only when bucket+0x10 equals the key length and bcmp (slot
0x64df9f8, dynsym 11) of bucket+0x08 against the key bytes
returns 0; (5) on a hit the body copies the bucket's old
0x40-byte value into the out scratch (so the dword the
caller tests is the displaced value's own first word), copies
the new value into the bucket, frees the incoming key's
buffer through the dealloc slot 0x64df4a0 -> 0x635de30 when
the descriptor's first word is nonzero (size = that word),
keeps the bucket's stored key record, and changes no map
word; (6) on a miss the body takes the first empty (0xff) or
deleted (0x80) control byte -- a deleted slot seen earlier in
the probe is preferred once a later group proves an empty
byte exists; if the byte at the remembered index is not
special it rescans the control block from its start -- then
writes the full bucket (key descriptor's 0x18 bytes at
+0x00..0x18, the new value at +0x18..0x58), writes the
pattern byte to the control byte at the slot index and to
its mirror at (index-0x10) & mask, updates the counters at
map+0x10..0x20 with one vector subtract (items at +0x18
grows by 1 on every fresh insert; growth left at +0x10
shrinks by 1 only when the consumed slot was empty, via
old_byte & 1: 0xff -> 1, 0x80 -> 0), writes only the qword 6
at out+0x00 and returns; (7) the landing pad drops the
not-yet-inserted value argument through 0x474ac30 (a
45-byte S-value drop whose own whole-.text census is this
one site) and frees the incoming key buffer the same way
before resuming the unwind.  Static evidence only; no
captured code is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export, require

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'

OWNERS = {
    'map_insert': (
        0x474b620, 0x474ba5d,
        'f6d9ca4362a1a81c592c33e5e75d6522a738b71a143b4c6b9bcb0b1739cd6658'),
}
BOUNDARIES = {
    'insert_helper': (
        0x4741960, 0x4742124,
        '19ab10dcba77aea7e558737bddc7bace985b7d49bc254b69d731e23bb805136d'),
    'grow_reserve': (
        0x4742aa0, 0x4743347,
        'dddec9130ff0171ebc861ae72351d0e4d846e76cbbd9811c5bed5d56d0ac4a67'),
    'record_drop': (
        0x4742960, 0x4742a93,
        '1aae44edc7f846da821541c9455706506403ae72981926a7927dd0aa0a3069e1'),
    'value_drop': (
        0x474ac30, 0x474ac5d,
        'a40c63266a40637f39a94b76a535c5f934ad1679a466075465f8f8871e569c87'),
    'next_body': (
        0x474ba60, 0x474bcd3,
        '4527e1e0d1ad267cdd6951f2eb2898a962a2124d6096038fd63087ea43637d44'),
}

OWNER_PINS = {
    'fnv_basis': (0x474b64f,
                  bytes.fromhex('48bd25232284e49cf2cb')),
    'fnv_prime': (0x474b659,
                  b'H\xb8\xb3\x01\x00\x00\x00\x01\x00\x00'),
    'empty_hash_const': (0x474b678,
                         b'H\xbdn\xeb\x02\x86Lrd\xaf'),
    'ff_fold': (0x474b727, b'H\x81\xf5\xff\x00\x00\x00'),
    'growth_cmp': (0x474b737, b'H\x83\x7e\x10\x00'),
    'ctrl_load': (0x474b742, b'L\x8b&H'),
    'mask_load': (0x474b745, b'H\x8bV\x08'),
    'h2_shift': (0x474b74c, b'H\xc1\xeb9'),
    'bucket_len_cmp': (0x474b7d4, bytes.fromhex('4b3b4c34b8')),
    'bcmp_call': (0x474b7eb, b'A\xff\xd7'),
    'hit_copy0': (0x474b88d, b'A\x0f\x10F\xc0'),
    'keyfree_test': (0x474b8e2, b'H\x8b0H\x85\xf6\x0f'),
    'ctrl_store_a': (0x474b955, b'A\x88\x1c<'),
    'ctrl_store_b': (0x474b959, b'A\x88\\\x0c\x10'),
    'counter_store': (0x474b977, b'\xf3\x0f\x7fF\x10'),
    'bucket_first_store': (0x474b9c7, b'A\x0f\x11D\x04'),
    'tag6_store': (0x474b9d2, b'H\xc7\x03\x06\x00\x00\x00'),
}
OWNER_DIRECT_CALLS = {
    'value_drop_call': (0x474ba36, 0x474ac30),
}
OWNER_SLOT_CALLS = {
    'grow_call': (0x474ba06, 0x64eaf78),
    'dealloc_call_hit': (0x474b8f4, 0x64df4a0),
    'dealloc_call_pad': (0x474ba49, 0x64df4a0),
    'unwind_tail_call': (0x474ba57, 0x64df4c0),
}
HELPER_PINS = {
    'result_cmp': (0x474202a,
                   b'\x83\xbc$\x00\x01\x00\x00\x06'),
}
HELPER_DIRECT_CALLS = {
    'insert_call': (0x4742025, 0x474b620),
}

SLOT_BINDINGS_WANTED = {
    'bcmp': 0x64df9f8, 'dealloc': 0x64df4a0,
    'grow_fn': 0x64eaf78, 'unwind_tail': 0x64df4c0,
}
EXPECTED_BINDINGS = {
    'bcmp': ('glob', 'bcmp'),
    'dealloc': ('rela', '0x635de30'),
    'grow_fn': ('rela', '0x4742aa0'),
    'unwind_tail': ('rela', '0x1680cab'),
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
    _exact_dict(BOUNDARIES, "boundaries")
    _exact_pinned(BOUNDARIES, "boundaries")
    _exact_dict(EXPECTED_BINDINGS, "expected bindings")
    _exact_pinned(EXPECTED_BINDINGS, "expected bindings")
    _exact_dict(HELPER_DIRECT_CALLS, "helper direct calls")
    _exact_pinned(HELPER_DIRECT_CALLS, "helper direct calls")
    _exact_dict(HELPER_PINS, "helper pins")
    _exact_pinned(HELPER_PINS, "helper pins")
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_dict(OWNER_DIRECT_CALLS, "owner direct calls")
    _exact_pinned(OWNER_DIRECT_CALLS, "owner direct calls")
    _exact_dict(OWNER_PINS, "owner pins")
    _exact_pinned(OWNER_PINS, "owner pins")
    _exact_dict(OWNER_SLOT_CALLS, "owner slot calls")
    _exact_pinned(OWNER_SLOT_CALLS, "owner slot calls")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_dict(SLOT_BINDINGS_WANTED, "slot bindings wanted")
    _exact_pinned(SLOT_BINDINGS_WANTED, "slot bindings wanted")
    _exact_path(TARGET, "target")
    _exact_list(WINDOWS, "windows")
    _exact_pinned(WINDOWS, "windows")

def read(data, va, n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    for s in sections(data):
        if s['type'] != 8 and s['address'] <= va < s['address'] + s['size']:
            off = s['offset'] + va - s['address']
            if off + n > s['offset'] + s['size']:
                break
            return off, data[off:off + n]
    raise ValueError(f'unmapped {va:#x}')


def _pin(data, site, expected, label):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    if type(expected) is not bytes:
        raise ValueError("expected must be exact bytes")
    _exact_str(label, "label")
    if read(data, site, len(expected))[1] != expected:
        raise ValueError(f'{label} changed')


def _pins(data, table, role):
    _exact_image_data(data, "data")
    _exact_pin_table(table)
    _exact_str(role, "role")
    for label, (site, expected) in table.items():
        _pin(data, site, expected, f'{role} {label}')


def _slot_call(data, site, slot, label):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    raw = read(data, site, 6)[1]
    require(raw[:2] in (b'\xff\x15', b'\xff%'),
            f'{label} is not a slot call')
    disp = struct.unpack('<i', raw[2:])[0]
    require(site + 6 + disp == slot, f'{label} slot changed')


def _direct_call(data, site, target, label):
    _exact_image_data(data, "data")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_int(target, "target", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    raw = read(data, site, 5)[1]
    require(raw[:1] == b'\xe8', f'{label} is not a direct call')
    rel = struct.unpack('<i', raw[1:])[0]
    require(site + 5 + rel == target, f'{label} target changed')


def _relocations(data):
    _exact_image_data(data, "data")
    s = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    out = {}
    for off in range(s['offset'], s['offset'] + s['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', data, off)
        out[offset] = {'type': info & 0xffffffff,
                       'symbol': info >> 32, 'addend': addend}
    return out


def _dynsym_names(data):
    _exact_image_data(data, "data")
    secs = sections(data)
    sym = next(s for s in secs if s['name'] == '.dynsym')
    strs = next(s for s in secs if s['name'] == '.dynstr')
    names = {}
    for i, off in enumerate(range(sym['offset'],
                                  sym['offset'] + sym['size'], 24)):
        noff = struct.unpack_from('<I', data, off)[0]
        end = data.index(b'\x00', strs['offset'] + noff)
        names[i] = data[strs['offset'] + noff:end].decode()
    return names


def slot_bindings(data):
    _exact_image_data(data, "data")
    rel = _relocations(data)
    names = _dynsym_names(data)
    out = {}
    for name, slot in SLOT_BINDINGS_WANTED.items():
        entry = rel[slot]
        kind, want = EXPECTED_BINDINGS[name]
        if kind == 'rela':
            got = hex(entry['addend'])
            out[name] = {'slot': hex(slot), 'type': entry['type'],
                         'addend': got}
            if got != want:
                raise ValueError(f'slot binding {name} changed')
        else:
            got = names[entry['symbol']]
            out[name] = {'slot': hex(slot), 'type': entry['type'],
                         'symbol': entry['symbol'], 'name': got}
            if got != want:
                raise ValueError(f'slot binding {name} changed')
    return out


def direct_call_census(data, targets):
    _exact_image_data(data, "data")
    _exact_targets(targets)
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    raw = data[text['offset']:text['offset'] + text['size']]
    base = text['address']
    found = {t: [] for t in targets}
    for i in range(len(raw) - 5):
        if raw[i] == 0xe8:
            disp = struct.unpack_from('<i', raw, i + 1)[0]
            tgt = base + i + 5 + disp
            if tgt in found:
                found[tgt].append(base + i)
    return {hex(k): [hex(x) for x in v] for k, v in found.items()}


def fnv1a_ff_empty():
    h = (0xcbf29ce484222325 ^ 0xff) * 0x100000001b3 % (1 << 64)
    return hex(h)


def analyze(data):
    _exact_image_data(data, "data")
    _exact_tables()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('wrong node115 capture')
    _pins(data, OWNER_PINS, 'map_insert')
    for label, (site, target) in OWNER_DIRECT_CALLS.items():
        _direct_call(data, site, target, f'map_insert {label}')
    for label, (site, slot) in OWNER_SLOT_CALLS.items():
        _slot_call(data, site, slot, f'map_insert {label}')
    _pins(data, HELPER_PINS, 'insert_helper')
    for label, (site, target) in HELPER_DIRECT_CALLS.items():
        _direct_call(data, site, target, f'insert_helper {label}')
    bindings = slot_bindings(data)
    census = direct_call_census(data, (0x474b620, 0x474ac30))
    if census['0x474b620'] != ['0x4742025']:
        raise ValueError('map insert caller census changed')
    if census['0x474ac30'] != ['0x474ba36']:
        raise ValueError('value drop caller census changed')
    if fnv1a_ff_empty() != '0xaf64724c8602eb6e':
        raise ValueError('empty-key hash constant mismatch')
    _, fs, _ = fde_extents(data)
    fdes = {(f['start'], f['end']): f for f in fs}

    def frame_records(a, b, sha, role):
        if (a, b) not in fdes:
            raise ValueError(f'{role} scope FDE changed')
        offset, raw = read(data, a, b - a)
        digest = hashlib.sha256(raw).hexdigest()
        if digest != sha:
            raise ValueError(f'{role} body changed')
        records = {}
        for kind in ['fde', 'cie']:
            va = fdes[(a, b)][kind]
            n = struct.unpack('<I', read(data, va, 4)[1])[0] + 4
            records[kind] = {'va': hex(va),
                             'bytes_hex': read(data, va, n)[1].hex()}
        return {'role': role, 'start': hex(a), 'end': hex(b),
                'file_offset': hex(offset), 'bytes': b - a,
                'sha256': digest, 'frames': records}

    owners = [frame_records(a, b, sha, role)
              for role, (a, b, sha) in OWNERS.items()]
    boundaries = [frame_records(a, b, sha, role)
                  for role, (a, b, sha) in BOUNDARIES.items()]
    return {
        'target_sha256': SHA,
        'owners': owners,
        'boundaries': boundaries,
        'slot_bindings': bindings,
        'direct_call_census': census,
        'empty_key_hash': fnv1a_ff_empty(),
        'call_args': {
            'rdi': 'out scratch in the caller (returned in rax); the '
                   'caller tests the dword at +0x00 against 6',
            'rsi': 'map pointer (&S+0x20 in the insert helper)',
            'rdx': 'key descriptor {len +0x00, byte ptr +0x08, '
                   'len +0x10}',
            'rcx': 'pointer to the 0x40-byte new value block',
        },
        'map_fields': [
            {'offset': '0x00', 'role': 'control-byte base pointer; '
                                       'buckets are the 0x58-byte '
                                       'records before it'},
            {'offset': '0x08', 'role': 'bucket mask (probe indexes '
                                       'are ANDed with it)'},
            {'offset': '0x10', 'role': 'growth left: tested against '
                                       '0 before the probe (grow '
                                       'call); decremented only '
                                       'when a fresh insert '
                                       'consumes an empty (0xff) '
                                       'slot'},
            {'offset': '0x18', 'role': 'item count: the insert '
                                       'helper probes only when '
                                       'it is nonzero; incremented '
                                       'by 1 on every fresh insert'},
        ],
        'bucket_layout': {
            'size': '0x58',
            'address': 'ctrl - (index+1)*0x58',
            'key_record': [
                {'offset': '0x00', 'role': 'first descriptor word '
                                           '(the head length)'},
                {'offset': '0x08', 'role': 'key byte pointer '
                                           '(bcmp target on a '
                                           'candidate)'},
                {'offset': '0x10', 'role': 'key length (compared '
                                           'against the probe key '
                                           'length first)'},
            ],
            'value': {'offset': '0x18', 'bytes': '0x40',
                      'role': 'the stored child S block'},
        },
        'result_variants': [
            'fresh insert: only the qword 6 is stored at out+0x00; '
            'the bucket, both control bytes and the counters are '
            'the mutation',
            'replace (key already present): the full 0x40-byte '
            'displaced value is copied to out+0x00..0x40, so the '
            'dword the caller tests is the displaced value\'s own '
            'first word; the new value overwrites the bucket\'s '
            'value, the stored key record is kept, the incoming '
            'key buffer is freed through the dealloc slot when '
            'the descriptor\'s first word is nonzero, and no map '
            'word changes',
        ],
        'counter_rule': 'one psubq at 0x474b973 against the '
                        'constant {0, -1} at 0x450790, stored back '
                        'at map+0x10: items (+0x18) += 1 always; '
                        'growth left (+0x10) -= (old control byte '
                        '& 1), which is 1 for an empty (0xff) slot '
                        'and 0 for a deleted (0x80) slot',
        'phases': [
            'hash: FNV-1a over the key bytes (descriptor +0x08 '
            'ptr, +0x10 len) with a final 0xff byte folded in; '
            'len 0 uses the constant hash of [0xff]; the control '
            'pattern is hash >> 0x39',
            'grow: if map+0x10 (growth left) is 0, call slot '
            '0x64eaf78 -> 0x4742aa0 (boundary) with (map, 1, '
            'map+0x20, 1), then reload the control pointer and '
            'the mask and fall into the probe',
            'probe: 16-byte control groups from (hash & mask), '
            'triangular group steps; per candidate lane, bucket '
            'index = (group + lane) & mask; hit needs bucket+0x10 '
            '== key len and bcmp(bucket+0x08, key, len) == 0; '
            'matched lanes are peeled (mask &= mask-1) and the '
            'rest of the group is retried',
            'replace: copy the bucket value (bucket+0x18, 0x40 '
            'bytes) to the out scratch, copy the new value into '
            'the bucket, free the incoming key buffer via the '
            'dealloc slot when descriptor word0 != 0, return '
            'the out pointer',
            'fresh insert: remember the first deleted (0x80) slot '
            'of the probe; a group containing an empty (0xff) '
            'byte confirms the insertion point (the remembered '
            'deleted slot if one was seen, else the group\'s '
            'first special byte; if the byte at the remembered '
            'index is not special, rescan the control block from '
            'its start for the first special byte); write the '
            'key record and value into the bucket, set the '
            'control byte at the index and its mirror at '
            '(index-0x10) & mask to the pattern byte, apply the '
            'counter update, store qword 6 at out+0x00, return',
            'unwind: the landing pad drops the value argument '
            'through 0x474ac30 (boundary), frees the incoming '
            'key buffer through the dealloc slot when descriptor '
            'word0 != 0, and resumes the unwind (tail slot '
            '0x64df4c0 -> 0x1680cab)',
        ],
        'verdict': (
            'The map insert 0x474b620 is the hashbrown-style '
            'insert behind the S-rooted map: it FNV-1a hashes '
            'the key (0xff-terminated, as the helper\'s probe '
            'does), grows the table through 0x4742aa0 when the '
            'growth-left word at map+0x10 is 0, and probes '
            '16-byte control groups over the table at map+0x00 '
            '/ map+0x08. On a hit it swaps the value in place: '
            'the displaced 0x40-byte value is copied to the '
            'caller\'s out scratch (its own first word is the '
            'dword the caller tests), the incoming key buffer '
            'is freed, and no map word changes. On a miss it '
            'writes the {len, ptr, len} key record at bucket '
            '+0x00..0x18 and the 0x40-byte value at bucket '
            '+0x18..0x58 of the 0x58-byte bucket before the '
            'control bytes, sets the slot\'s control byte and '
            'its mirror, bumps the item count at map+0x18, '
            'charges growth left at map+0x10 only for a truly '
            'empty slot, and marks the result with the single '
            'qword 6 at out+0x00 -- the variant the caller '
            'returns on without any cleanup.'),
    }


def _objdump(path, start, end):
    _exact_path_or_text(path, "path")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    return subprocess.check_output(
        ['objdump', '-d', '-M', 'intel', '--insn-width=16',
         f'--start-address={start:#x}', f'--stop-address={end:#x}',
         str(path)]).decode('utf-8')


WINDOWS = [
    ('map_insert_objdump.txt', 0x474b620, 0x474ba5d,
     [s for s, _ in OWNER_PINS.values()]
     + [s for s, _ in OWNER_DIRECT_CALLS.values()]
     + [s for s, _ in OWNER_SLOT_CALLS.values()]),
    ('insert_helper_callsite_objdump.txt', 0x474200a, 0x4742032,
     [s for s, _ in HELPER_PINS.values()]
     + [s for s, _ in HELPER_DIRECT_CALLS.values()]),
]


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError('wrong node115 capture')
    report = analyze(data)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
            dir=output, suffix='.elf', delete=False) as handle:
        handle.write(data)
        snapshot = Path(handle.name)
    try:
        native = subprocess.check_output(
            ['readelf', '--debug-dump=frames-interp',
             str(snapshot)]).decode('utf-8')
        lines = []
        for role, (a, b, _) in list(OWNERS.items()) + \
                list(BOUNDARIES.items()):
            rows = [l for l in native.splitlines()
                    if f'pc={a:016x}..{b:016x}' in l]
            if len(rows) != 1:
                raise ValueError('native FDE disagreement')
            lines.extend(rows)
        for name, start, end, sites in WINDOWS:
            asm = _objdump(snapshot, start, end)
            ins = decode_export(asm, start, end,
                                read(data, start, end - start)[1])
            if not set(sites) <= set(ins):
                raise ValueError(f'{name} evidence site not a '
                                 'native instruction start')
            (output / name).write_bytes(
                asm.replace(str(snapshot),
                            '<authenticated-node115>').encode('utf-8'))
    finally:
        snapshot.unlink()
    (output / 'frames.txt').write_bytes(
        ('\n'.join(lines) + '\n').encode('utf-8'))
    (output / 'records.json').write_bytes(
        (json.dumps(report, indent=2) + '\n').encode('utf-8'))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=TARGET)
    p.add_argument('--output', type=Path,
                   default=ROOT / 'work/map-insert115')
    args = p.parse_args()
    report = generate(args.binary, args.output)
    print(json.dumps({'functions': len(report['owners']),
                      'bytes': sum(x['bytes'] for x in report['owners']),
                      'executed': False}))
