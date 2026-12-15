#!/usr/bin/env python3
"""Regenerate the RE-005 node 115 rmp-signable serializer packet.

The serializer at 0x36aa9a0 is the only retained owner whose panic path
names l1/src/action/rmp_signable.rs (line 14, column 55). This tool pins
the exact payload write order it performs on its source record, the
variant rule that extends the payload, the tag rule that selects the
one-byte result string, and the constants of the result record it
returns, without executing the captured code.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

from artifacts import ROOT
from elf_index import sections
from fde_extents import fde_extents
from foundation_millis import decode_export

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-005-node115-rmp-signable-layout'
TARGET_SIZE = 105_896_032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SERIALIZER = (0x36aa9a0, 0x36aade6)
CALLER_A = (0x36aadf0, 0x36aaf0e)
CALLER_B = (0x36aaf10, 0x36aaff6)
OWNERS = {'serializer': SERIALIZER, 'caller_a': CALLER_A, 'caller_b': CALLER_B}
WRITER_CTOR = 0x36b1600
GROW_HELPER = 0x43bd910
SOURCE_FILE = b'l1/src/action/rmp_signable.rs'
SOURCE_FILE_VA = 0x4470c4
LOC_VA = 0x6468c58
PANIC_MESSAGE = b'called `Result::unwrap()` on an `Err` value'
PANIC_MESSAGE_VA = 0x79dbe4
CALLER_B_MESSAGE_VA = 0x7c6275
CONTINUE_HEAD = 0x8000000000000004
TAG_EQUAL = 3
TAG_BYTE_BASE = 0x62
RESULT_MARK = 0x539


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
    _exact_dict(BRANCHES, "branches")
    _exact_pinned(BRANCHES, "branches")
    _exact_tuple(CALLER_A, "caller a")
    _exact_pinned(CALLER_A, "caller a")
    _exact_tuple(CALLER_B, "caller b")
    _exact_pinned(CALLER_B, "caller b")
    _exact_int(CALLER_B_MESSAGE_VA, "caller b message va", 1 << 512, -(1 << 512))
    _exact_list(CALLER_PINS, "caller pins")
    _exact_pinned(CALLER_PINS, "caller pins")
    _exact_int(CONTINUE_HEAD, "continue head", 1 << 512, -(1 << 512))
    _exact_int(GROW_HELPER, "grow helper", 1 << 512, -(1 << 512))
    _exact_list(GROW_SITES, "grow sites")
    _exact_pinned(GROW_SITES, "grow sites")
    _exact_int(LOC_VA, "loc va", 1 << 512, -(1 << 512))
    _exact_dict(OWNERS, "owners")
    _exact_pinned(OWNERS, "owners")
    _exact_path(PACKET, "packet")
    _exact_bytes(PANIC_MESSAGE, "panic message")
    _exact_int(PANIC_MESSAGE_VA, "panic message va", 1 << 512, -(1 << 512))
    _exact_int(RESULT_MARK, "result mark", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_tuple(SERIALIZER, "serializer")
    _exact_pinned(SERIALIZER, "serializer")
    _exact_list(SERIALIZER_PINS, "serializer pins")
    _exact_pinned(SERIALIZER_PINS, "serializer pins")
    _exact_bytes(SOURCE_FILE, "source file")
    _exact_int(SOURCE_FILE_VA, "source file va", 1 << 512, -(1 << 512))
    _exact_int(TAG_BYTE_BASE, "tag byte base", 1 << 512, -(1 << 512))
    _exact_int(TAG_EQUAL, "tag equal", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_int(WRITER_CTOR, "writer ctor", 1 << 512, -(1 << 512))

def read(data, va, n):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    for sec in sections(data):
        if sec['type'] != 8 and sec['address'] <= va and va + n <= sec['address'] + sec['size']:
            return data[sec['offset'] + va - sec['address']:sec['offset'] + va - sec['address'] + n]
    raise ValueError(f'unmapped read {va:#x}+{n}')


def relocations(data):
    _exact_image_data(data, "data")
    sec = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    out = {}
    for off, info, add in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
        if info & 0xffffffff == 8:
            out[off] = add
    return out


def _pin(body, base, va, hexbytes, what):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_str(hexbytes, "hexbytes")
    _exact_str(what, "what")
    want = bytes.fromhex(hexbytes)
    if body[va - base:va - base + len(want)] != want:
        raise ValueError(f'byte pin failed for {what} at {va:#x}')


def _call_target(body, base, va, insn_len=5):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(insn_len, "insn_len", 1 << 512, -(1 << 512))
    disp = struct.unpack_from('<i', body, va - base + 1)[0]
    return va + insn_len + disp


def _rip_target(body, base, va, insn_len, disp_at):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(insn_len, "insn_len", 1 << 512, -(1 << 512))
    _exact_int(disp_at, "disp_at", 1 << 512, -(1 << 512))
    disp = struct.unpack_from('<i', body, va - base + disp_at)[0]
    return va + insn_len + disp


# (va, hex bytes, what) pins inside the serializer body. Together they fix
# the write order, the variant rule, the tag rule and the result record.
SERIALIZER_PINS = [
    (0x36aa9dc, 'c744242800040001', 'writer spec dword 0x01000400'),
    (0x36aa9fb, '48b80400000000000080', 'writer continuation head immediate'),
    (0x36aaa05, '4839842420010000', 'compare returned writer head'),
    (0x36aaa13, '4c8b742450', 'load helper-produced initial buffer length'),
    (0x36aaa26, '4d8b6710', 'load u64 field at source +0x10'),
    (0x36aaa3e, '490fcc', 'bswap of the +0x10 field'),
    (0x36aaa46, '4e892431', 'store of the big-endian +0x10 field'),
    (0x36aaa53, '41807f1801', 'compare byte at source +0x18 against 1'),
    (0x36aaa6d, '42c644310801', 'write payload byte 0x01 for a set flag'),
    (0x36aaaca, '42c644310800', 'write payload byte 0x00 for a clear flag'),
    (0x36aaa73, '4983c609', 'cursor advances to 9 after the flag byte'),
    (0x36aaa83, '4883f813', 'capacity check for the 20-byte copy'),
    (0x36aaa8d, '498d4719', 'address of the 20-byte field at source +0x19'),
    (0x36aaa96, '8b5010', 'load of the last 4 of the 20 bytes'),
    (0x36aaa99, '4289543110', 'store of the last 4 of the 20 bytes'),
    (0x36aaa9e, '0f1000', 'load of the first 16 of the 20 bytes'),
    (0x36aaaa1, '420f110431', 'store of the first 16 of the 20 bytes'),
    (0x36aaaa6, '4983c614', 'cursor advances by 0x14'),
    (0x36aaaaf, '41833f01', 'compare variant dword at source +0x00 against 1'),
    (0x36aaab5, 'eb73', 'present-option variant miss skips extra suffix'),
    (0x36aaad0, '4983c609', 'absent-option cursor advances by 9'),
    (0x36aaad9, '41833f01', 'absent-option variant comparison against 1'),
    (0x36aaaf3, '42c6043000', 'variant tag byte 0x00'),
    (0x36aaaf8, '49ffc6', 'variant tag advances cursor by one'),
    (0x36aab00, '4d8b7f08', 'load u64 field at source +0x08'),
    (0x36aab15, '490fcf', 'bswap of the +0x08 field'),
    (0x36aab1d, '4e893c30', 'store of the big-endian +0x08 field'),
    (0x36aab21, '4983c608', 'variant u64 advances cursor by eight'),
    (0x36aab9c, '48c784241001000088000000', 'assembly record length mark 0x88'),
    (0x36aaba8, '66c78424180100000100', 'assembly record word mark 1'),
    (0x36aabd0, 'bae0000000', 'assembly consumes 0xe0 bytes'),
    (0x36aabe3, 'ba20000000', 'assembly consumes 0x20 bytes'),
    (0x36aac32, '4080fd03', 'compare tag argument against 3'),
    (0x36aac39, 'b262', 'tag byte base 0x62'),
    (0x36aac3b, '28ca', 'tag byte subtraction'),
    (0x36aac3d, '8810', 'store of the tag byte'),
    (0x36aac4e, '48c70301000000', 'result word at +0x00 is 1'),
    (0x36aac59, '48c7431001000000', 'result length at +0x10 is 1'),
    (0x36aac79, '48c7433839050000', 'result mark at +0x38 is 0x539'),
    (0x36aad6c, 'be2b000000', 'panic message length 0x2b'),
]
# These are deciding edges, not an instruction evaluator. Decode their
# condition and relative destination, then require the measured relation.
BRANCHES = {
    'writer_head': (0x36aaa0d, 'not_equal', 0x36aad04, 6),
    'optional_field': (0x36aaa58, 'not_equal', 0x36aaab7, 2),
    'variant_after_present_option': (0x36aaab3, 'equal', 0x36aaadf, 2),
    'variant_after_absent_option': (0x36aaadd, 'not_equal', 0x36aab2a, 2),
}
GROW_SITES = [
    (0x36aaca7, 0x36aac94, 8),
    (0x36aacd0, 0x36aacbd, 0x14),
    (0x36aacf5, 0x36aace2, 8),
]
CALLER_PINS = [
    ('caller_a', 0x36aae8f, '66b87e00', 'caller_a first result word 0x007e'),
    ('caller_a', 0x36aaed0, '66b8a201', 'caller_a second result word 0x01a2'),
    ('caller_b', 0x36aafb4, 'be2b000000', 'caller_b panic message length 0x2b'),
]


def tag_byte(tag):
    """Tag policy on the admitted u8 domain used by the measured callers."""
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    return TAG_BYTE_BASE - (1 if tag == TAG_EQUAL else 0)


def branch_facts(body, base):
    _exact_image_data(body, "body")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    facts = {}
    for name, (va, expected_condition, expected_target, expected_size) in BRANCHES.items():
        at = va - base
        opcode = body[at]
        if opcode in (0x74, 0x75):
            size, code = 2, opcode
            displacement = struct.unpack_from('<b', body, at + 1)[0]
        elif body[at:at + 2] in (b'\x0f\x84', b'\x0f\x85'):
            size, code = 6, body[at + 1] - 0x10
            displacement = struct.unpack_from('<i', body, at + 2)[0]
        else:
            raise ValueError(f'branch encoding changed for {name} at {va:#x}')
        condition = 'equal' if code == 0x74 else 'not_equal'
        target = va + size + displacement
        if (condition, target, size) != (expected_condition, expected_target, expected_size):
            raise ValueError(f'branch relation changed for {name} at {va:#x}')
        facts[name] = {'site': hex(va), 'condition': condition,
                       'target': hex(target), 'fallthrough': hex(va + size),
                       'bytes_hex': body[at:at + size].hex()}
    return facts


def write_order():
    return [
        {'step': 1, 'source_offset': '0x10', 'width': 8,
         'rule': 'u64 stored big-endian (bswap before the store)',
         'evidence': ['0x36aaa26', '0x36aaa3e', '0x36aaa46']},
        {'step': 2, 'source_offset': '0x18', 'width': 1,
         'rule': 'payload byte 0x01 iff the stored byte equals 1, else 0x00',
         'evidence': ['0x36aaa53', '0x36aaa6d', '0x36aaaca']},
        {'step': 3, 'source_offset': '0x19', 'width': 20,
         'rule': '20 bytes copied verbatim only when the byte at source +0x18 equals 1',
         'condition': {'source_offset': '0x18', 'width': 1, 'equals': 1},
         'evidence': ['0x36aaa53', '0x36aaa58', '0x36aaa8d', '0x36aaa96',
                      '0x36aaa99', '0x36aaa9e', '0x36aaaa1', '0x36aaaa6']},
        {'step': 4, 'source_offset': None, 'width': 1,
         'rule': 'single 0x00 byte, only when the dword at source +0x00 equals 1',
         'evidence': ['0x36aaaaf', '0x36aaab3', '0x36aaad9', '0x36aaadd', '0x36aaaf3']},
        {'step': 5, 'source_offset': '0x08', 'width': 8,
         'rule': 'u64 stored big-endian, only when the dword at source +0x00 equals 1',
         'evidence': ['0x36aaaaf', '0x36aaab3', '0x36aaad9', '0x36aaadd',
                      '0x36aab00', '0x36aab15', '0x36aab1d']},
    ]


def analyze(data):
    _exact_image_data(data, "data")
    if len(data) != TARGET_SIZE:
        raise ValueError('expected pinned node115')
    _summary, extents, _records = fde_extents(data)
    by_start = {e['start']: e for e in extents}
    owners = {}
    text_sec = next(s for s in sections(data) if s['name'] == '.text')
    for role, (start, end) in OWNERS.items():
        ext = by_start.get(start)
        if ext is None or ext['end'] != end:
            raise ValueError(f'FDE extent mismatch for {role}')
        body = read(data, start, end - start)
        owners[role] = {'role': role, 'start': hex(start), 'end': hex(end),
                        'file_offset': hex(text_sec['offset'] + start - text_sec['address']),
                        'bytes': end - start, 'sha256': hashlib.sha256(body).hexdigest(), 'frames': {}}
    body = read(data, SERIALIZER[0], SERIALIZER[1] - SERIALIZER[0])
    base = SERIALIZER[0]
    for va, hexbytes, what in SERIALIZER_PINS:
        _pin(body, base, va, hexbytes, what)
    branches = branch_facts(body, base)
    if _call_target(body, base, 0x36aa9f6) != WRITER_CTOR:
        raise ValueError('writer constructor call target mismatch')
    for site, size_va, size in GROW_SITES:
        _pin(body, base, size_va, 'ba' + struct.pack('<I', size).hex(), f'grow size {size}')
        if _call_target(body, base, site) != GROW_HELPER:
            raise ValueError('grow helper call target mismatch')
    bodies = {role: read(data, rng[0], rng[1] - rng[0]) for role, rng in OWNERS.items()}
    for role, va, hexbytes, what in CALLER_PINS:
        _pin(bodies[role], OWNERS[role][0], va, hexbytes, what)
    callers = direct_callers(data)
    if [c['site'] for c in callers] != ['0x36aae0d', '0x36aaf2a']:
        raise ValueError('direct caller census mismatch')
    loc = unwrap_site(data)
    if read(data, PANIC_MESSAGE_VA, len(PANIC_MESSAGE)) != PANIC_MESSAGE:
        raise ValueError('serializer panic message mismatch')
    if read(data, CALLER_B_MESSAGE_VA, len(PANIC_MESSAGE)) != PANIC_MESSAGE:
        raise ValueError('caller_b panic message mismatch')
    steps = write_order()
    # Cursor increments are read from the authenticated, pinned instructions.
    # The conditional branches above establish which increments are reached.
    base_suffix = body[0x36aaad0 - base + 3]
    optional_width = body[0x36aaaa6 - base + 3]
    variant_width = 1 + body[0x36aab21 - base + 3]
    continuation_head = struct.unpack_from('<Q', body, 0x36aa9fb - base + 2)[0]
    return {'target_sha256': TARGET_SHA256, 'owners': [owners[r] for r in ('serializer', 'caller_a', 'caller_b')],
            'write_order': steps,
            'branches': branches,
            'suffix_bytes': {
                'scope': 'bytes appended after an unresolved helper-produced prefix',
                'option_byte_one': {'variant_other': base_suffix + optional_width,
                                    'variant_one': base_suffix + optional_width + variant_width},
                'option_byte_other': {'variant_other': base_suffix,
                                      'variant_one': base_suffix + variant_width},
                'variant_delta': variant_width},
            'tag_byte': {'argument': 'third argument (edx)', 'compared_against': TAG_EQUAL,
                         'byte_if_equal': hex(tag_byte(TAG_EQUAL)), 'byte_otherwise': hex(tag_byte(TAG_EQUAL + 1)),
                         'allocation_bytes': 1},
            'result_record': {'word_at_0x00': 1, 'string_pointer_at_0x08': 'fresh 1-byte allocation',
                              'string_length_at_0x10': 1, 'bytes_at_0x18': '32 bytes assembled from the '
                              '0xe0-byte record and the 0x20-byte record', 'mark_at_0x38': hex(RESULT_MARK),
                              'zero_at_0x40_to_0x58': True},
            'writer': {'constructor': hex(WRITER_CTOR), 'spec_dword': '0x01000400',
                       'continue_head': hex(continuation_head),
                       'continue_if': 'returned first qword equals continue_head',
                       'otherwise': 'conditional buffer release, then diagnostic call and UD2',
                       'initial_prefix_length': 'loaded from helper-updated [rsp+0x50] at 0x36aaa13; not established zero',
                       'grow_helper': hex(GROW_HELPER),
                       'grow_sizes': [8, 20, 8]},
            'unwrap_site': loc,
            'direct_callers': callers,
            'captured_code_executed': False,
            'limits': ('Static byte pins and one FDE extent census only. The packet names the '
                       'serializer by its own panic location inside l1/src/action/rmp_signable.rs; '
                       'it does not name the action type the source record encodes, does not claim '
                       'the 32 result bytes are any particular hash, does not recover the '
                       'helper-produced prefix or its length, does not close allocation, '
                       'growth, diagnostic or unwind helpers, does not decode the '
                       '0x01000400 writer spec dword, and does not follow the two callers\' own '
                       'callers. The tag argument is forwarded by both callers, so which tags '
                       'occur at runtime is a separate question. Suffix composition assumes '
                       'valid disjoint memory, stable source fields and normally returning '
                       'growth helpers preserving the live prefix, length and source record.')}


def unwrap_site(data):
    _exact_image_data(data, "data")
    rel = relocations(data)
    if rel.get(LOC_VA) != SOURCE_FILE_VA:
        raise ValueError('location relocation mismatch')
    raw = read(data, LOC_VA, 24)
    _ptr, length, line, col = struct.unpack('<QQII', raw)
    if length != len(SOURCE_FILE) or read(data, SOURCE_FILE_VA, length) != SOURCE_FILE:
        raise ValueError('location file string mismatch')
    if (line, col) != (14, 55):
        raise ValueError('location line/column mismatch')
    return {'file': SOURCE_FILE.decode(), 'line': line, 'column': col,
            'location_struct': hex(LOC_VA), 'message': PANIC_MESSAGE.decode(),
            'meaning': 'constructing the writer is unwrapped at this source site; a failed '
                       'construction reaches the panic path instead of returning an error'}


def direct_callers(data):
    _exact_image_data(data, "data")
    text = next(s for s in sections(data) if s['name'] == '.text')
    blob = data[text['offset']:text['offset'] + text['size']]
    base = text['address']
    _summary, extents, _records = fde_extents(data)
    starts = sorted(e['start'] for e in extents)
    ends = {e['start']: e['end'] for e in extents}
    import bisect
    sites = []
    idx = blob.find(b'\xe8')
    while idx != -1:
        site = base + idx
        if site + 5 + struct.unpack_from('<i', blob, idx + 1)[0] == SERIALIZER[0]:
            i = bisect.bisect_right(starts, site) - 1
            owner = starts[i] if i >= 0 and starts[i] <= site < ends[starts[i]] else None
            role = next((r for r, rng in OWNERS.items() if rng[0] == owner), None)
            sites.append({'site': hex(site), 'caller': role, 'caller_start': hex(owner) if owner else None})
        idx = blob.find(b'\xe8', idx + 1)
    return sites


def executable(path, args, marker=None):
    _exact_path_or_text(path, "path")
    if type(args) not in (list, tuple):
        raise ValueError("args must be an exact list or tuple")
    if marker is not None:
        _exact_str(marker, "marker")
    out = subprocess.run([path, *args], check=True, stdout=subprocess.PIPE).stdout.decode()
    if 'LLVM' in out or (marker is not None and marker not in out):
        raise ValueError(f'unexpected {path} output')
    return out


def generate(binary, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    data = Path(binary).read_bytes()
    if len(data) != TARGET_SIZE or hashlib.sha256(data).hexdigest() != TARGET_SHA256:
        raise ValueError('expected pinned node115')
    result = analyze(data)
    readelf = executable('readelf', ['-wf', str(binary)], marker='FDE').splitlines()
    for owner in result['owners']:
        start, end = OWNERS[owner['role']]
        lines = [l for l in readelf if 'FDE' in l and f'pc={start:016x}..{end:016x}' in l]
        if len(lines) != 1:
            raise ValueError(f'expected one FDE line for {owner["role"]}')
        fde_line = lines[0]
        cie_ref = fde_line.split('cie=')[1].split()[0]
        cie_lines = [l for l in readelf if len(l.split()) > 3 and l.split()[0] == cie_ref and ' CIE' in l]
        if len(cie_lines) != 1:
            raise ValueError(f'expected one CIE line for {owner["role"]}')
        eh = next(s for s in sections(data) if s['name'] == '.eh_frame')
        def record(line):
            off, size = int(line.split()[0], 16), int(line.split()[1], 16)
            raw = data[eh['offset'] + off:eh['offset'] + off + size + 4]
            return {'va': hex(eh['address'] + off), 'bytes_hex': raw.hex()}
        owner['frames'] = {'fde': record(fde_line), 'cie': record(cie_lines[0])}
    # Native validation: every pinned address must be an instruction start.
    pin_vas = {va for va, _h, _w in SERIALIZER_PINS}
    pin_vas |= {va for va, _condition, _target, _size in BRANCHES.values()}
    pin_vas |= {0x36aa9f6} | {s for s, _v, _z in GROW_SITES}
    pin_vas |= {va for _r, va, _h, _w in CALLER_PINS} | {0x36aae0d, 0x36aaf2a}
    for role, (start, end) in OWNERS.items():
        export = executable('objdump', ['-d', '-M', 'intel', f'--start-address={start:#x}',
                                        f'--stop-address={end:#x}', str(binary)], marker='Disassembly of section')
        starts = set(decode_export(export, start, end, read(data, start, end - start)))
        missing = {hex(v) for v in pin_vas if start <= v < end and v not in starts}
        if missing:
            raise ValueError(f'pinned addresses are not instruction starts in {role}: {missing}')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    frames = []
    for owner in result['owners']:
        start, end = OWNERS[owner['role']]
        frames += [l for l in readelf if 'FDE' in l and f'pc={start:016x}..{end:016x}' in l]
    (output / 'frames.txt').write_text('\n'.join(frames) + '\n')
    for role, (start, end) in OWNERS.items():
        dump = executable('objdump', ['-d', '-M', 'intel', '--insn-width=16', f'--start-address={start:#x}',
                                      f'--stop-address={end:#x}', str(binary)], marker='Disassembly of section')
        (output / f'{role}.objdump.txt').write_text(dump.replace(str(binary), '<authenticated-node115>'))
    (output / 'records.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    return result


def main():
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument('--binary', default=str(TARGET))
    ap.add_argument('--output', default=str(PACKET))
    a = ap.parse_args()
    generate(a.binary, a.output)


if __name__ == '__main__':
    main()
