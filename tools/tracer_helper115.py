#!/usr/bin/env python3
"""Python model of node #115's rocksdb::TracerHelper codec.

Reconstructs four functions from the node #115 binary
(work/hl-node-115.bin, SHA-256 a6e2897c...):

  * TracerHelper::ParseVersionStr  0x61b10f0
  * TracerHelper::EncodeTrace      0x61b1260
  * TracerHelper::DecodeTrace      0x61b13b0
  * TracerHelper::DecodeHeader     0x61b1670

The model is derived from the whole-function disassembly of each FDE;
every claim that can be checked against the binary bytes is checked by
tests/test_tracer_helper115.py (2,400 deterministic cases).

Trace layout (from the Encode/Decode bodies):
  +0x00  uint64 timestamp (little-endian)
  +0x08  uint8  type
  +0x18  std::string payload (ptr, size, capacity)

Encoded record layout (EncodeTrace output):
  timestamp u64 LE | type u8 | payload length u32 LE | payload bytes

Status codes follow rocksdb::Status::Code (kOk=0, kCorruption=2,
kIncomplete=7). The binary is never executed; the tool is a behavioural
model of the four functions only.

Usage:
  python3 tools/tracer_helper115.py --write-cases <path>
      Regenerate cases.tsv (2,400 rows) from the seeded generator.
  python3 tools/tracer_helper115.py --demo
      Print a short encode/decode round-trip demo.
"""

import argparse
import hashlib
import random
import struct
import sys
from pathlib import Path

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
MAX_STRING_SIZE = 0x3FFFFFFFFFFFFFFF
MAGIC = b"feedcafedeadbeef"

# Status codes (rocksdb::Status::Code).
K_OK = 0
K_CORRUPTION = 2
K_INCOMPLETE = 7

# Error messages, verbatim from .rodata (addresses in records.json).
MSG_VERSION_FORMAT = b"Corrupted trace file. Incorrect version format."
MSG_VERSION_FORMAT_NOPERIOD = b"Corrupted trace file. Incorrect version format"
MSG_DECODE_TRACE_FAILED = b"Decode trace string failed"
MSG_INCORRECT_HEADER = b"Corrupted trace file. Incorrect header."
MSG_INCORRECT_MAGIC = b"Corrupted trace file. Incorrect magic."

# The header trace's type byte. The binary checks `type == 1`; the
# upstream enum name for 1 is recorded in the packet README as an open
# question (the TraceType enumerators are not recoverable from the
# binary alone).
HEADER_TYPE = 1


class LengthError_(ValueError):
    """Mirror of std::length_error from std::string appends."""


class Status:
    """A rocksdb::Status value: code + message (empty when OK)."""

    def __init__(self, code=K_OK, message=b""):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_image_data(message, "message")
        self.code = code
        self.message = bytes(message)

    def ok(self):
        return self.code == K_OK

    def __eq__(self, other):
        return (
            isinstance(other, Status)
            and self.code == other.code
            and self.message == other.message
        )

    def __repr__(self):
        if self.ok():
            return "Status(OK)"
        return f"Status(code={self.code}, message={self.message!r})"


class Trace:
    """A rocksdb::Trace: timestamp, type byte, payload bytes."""

    def __init__(self, timestamp=0, type_=0, payload=b""):
        _exact_int(timestamp, "timestamp", 1 << 512, -(1 << 512))
        _exact_int(type_, "type_", 1 << 512, -(1 << 512))
        _exact_image_data(payload, "payload")
        self.timestamp = timestamp
        self.type = type_ & 0xFF
        self.payload = bytes(payload)

    def __eq__(self, other):
        return (
            isinstance(other, Trace)
            and self.timestamp == other.timestamp
            and self.type == other.type
            and self.payload == other.payload
        )

    def __repr__(self):
        return (
            f"Trace(timestamp={self.timestamp}, type={self.type}, "
            f"payload={self.payload!r})"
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
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(HEADER_TYPE, "header type", 1 << 512, -(1 << 512))
    _exact_int(K_CORRUPTION, "k corruption", 1 << 512, -(1 << 512))
    _exact_int(K_INCOMPLETE, "k incomplete", 1 << 512, -(1 << 512))
    _exact_int(K_OK, "k ok", 1 << 512, -(1 << 512))
    _exact_bytes(MAGIC, "magic")
    _exact_int(MAX_STRING_SIZE, "max string size", 1 << 512, -(1 << 512))
    _exact_bytes(MSG_DECODE_TRACE_FAILED, "msg decode trace failed")
    _exact_bytes(MSG_INCORRECT_HEADER, "msg incorrect header")
    _exact_bytes(MSG_INCORRECT_MAGIC, "msg incorrect magic")
    _exact_bytes(MSG_VERSION_FORMAT, "msg version format")
    _exact_bytes(MSG_VERSION_FORMAT_NOPERIOD, "msg version format noperiod")

def _to_int32(value):
    """Wrap an accumulated value to a signed 32-bit C++ int."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def parse_version_str(s):
    """Model of TracerHelper::ParseVersionStr.

    Returns (Status, version). The binary requires at least two '.'
    characters, then walks the whole string: '.' bytes are skipped,
    digit bytes accumulate value = value * 10 + digit (32-bit wrap),
    any other byte is an error. The value is the decimal concatenation
    of every digit run in the string, e.g. b"1.0.0" -> 100.
    """
    _exact_image_data(s, "s")
    if not isinstance(s, (bytes, bytearray)):
        raise TypeError("parse_version_str takes bytes")
    s = bytes(s)
    first = s.find(b".")
    if first < 0:
        return Status(K_CORRUPTION, MSG_VERSION_FORMAT), None
    if first == s.rfind(b"."):
        return Status(K_CORRUPTION, MSG_VERSION_FORMAT_NOPERIOD), None
    value = 0
    for ch in s:
        if ch == 0x2E:  # '.'
            continue
        if 0x30 <= ch <= 0x39:
            value = (value * 10 + (ch - 0x30)) & 0xFFFFFFFF
        else:
            return Status(K_CORRUPTION, MSG_VERSION_FORMAT_NOPERIOD), None
    return Status(), _to_int32(value)


def _check_append(cur_len, add_len):
    """std::string append capacity guard: throws length_error when the
    remaining capacity (0x3fffffffffffffff - size) is <= the chunk."""
    _exact_int(cur_len, "cur_len", 1 << 512, -(1 << 512))
    _exact_int(add_len, "add_len", 1 << 512, -(1 << 512))
    if MAX_STRING_SIZE - cur_len <= add_len:
        raise LengthError_("basic_string::_M_append: length_error")


def encode_trace(trace, out=b""):
    """Model of TracerHelper::EncodeTrace.

    Appends timestamp (8 bytes LE), the type byte, the payload length
    as a u32 LE (low 32 bits of the payload size), then the payload
    bytes. Returns the new bytes object.
    """
    _exact_obj(trace, "trace")
    _exact_image_data(out, "out")
    out = bytearray(out)
    _check_append(len(out), 8)
    out += struct.pack("<Q", trace.timestamp & 0xFFFFFFFFFFFFFFFF)
    _check_append(len(out), 1)
    out += bytes([trace.type & 0xFF])
    _check_append(len(out), 4)
    out += struct.pack("<I", len(trace.payload) & 0xFFFFFFFF)
    _check_append(len(out), len(trace.payload))
    out += trace.payload
    return bytes(out)


def decode_trace(data, trace):
    """Model of TracerHelper::DecodeTrace.

    Mutates `trace` in place and returns a Status. Rules, in order:
      * len(data) <= 7 -> kIncomplete, trace untouched.
      * timestamp = u64 LE from data[0:8] (written before the next check).
      * len(data) <= 12 -> kIncomplete, timestamp kept, type/payload
        untouched.
      * type = data[8]; payload = data[13:]. The 4-byte length field at
        data[9:13] is skipped and NEVER read or validated: a record
        whose declared length disagrees with the actual trailing bytes
        still decodes, with the whole remainder as the payload.
    """
    _exact_image_data(data, "data")
    _exact_obj(trace, "trace")
    if len(data) <= 7:
        return Status(K_INCOMPLETE, MSG_DECODE_TRACE_FAILED)
    trace.timestamp = struct.unpack_from("<Q", data, 0)[0]
    if len(data) <= 12:
        return Status(K_INCOMPLETE, MSG_DECODE_TRACE_FAILED)
    trace.type = data[8]
    trace.payload = bytes(data[13:])
    return Status()


def decode_header(data, trace):
    """Model of TracerHelper::DecodeHeader.

    First decodes the record with DecodeTrace (its status is kept in a
    temporary), then:
      * trace.type != 1 -> kCorruption "Incorrect header."
        (the DecodeTrace status is discarded).
      * len(trace.payload) < 16 or payload[:16] != MAGIC ->
        kCorruption "Incorrect magic." (the DecodeTrace status is
        discarded).
      * otherwise the DecodeTrace status is returned as-is (OK on a
        well-formed header record; the kIncomplete error survives when
        the decode failed but the incoming trace already had type 1
        and a magic payload).
    """
    _exact_image_data(data, "data")
    _exact_obj(trace, "trace")
    status = decode_trace(data, trace)
    if trace.type != HEADER_TYPE:
        return Status(K_CORRUPTION, MSG_INCORRECT_HEADER)
    if len(trace.payload) < len(MAGIC) or trace.payload[: len(MAGIC)] != MAGIC:
        return Status(K_CORRUPTION, MSG_INCORRECT_MAGIC)
    return status


# ---------------------------------------------------------------------------
# Case generation (2,400 deterministic cases, seeded).
# ---------------------------------------------------------------------------

def _gen_parse_cases(rng):
    _exact_obj(rng, "rng")
    cases = []
    # Hand-picked valid versions (value = digit concatenation).
    for s, want in [
        (b"1.0.0", 100), (b"0.0.0", 0), (b"12.34.56", 123456),
        (b"1.2.3.4", 1234), (b"..", 0), (b".1.2", 12), (b"1.2.", 12),
        (b"1..2.3", 123), (b"9.9.9", 999), (b"10.20.30", 102030),
        (b"0.0.1", 1), (b"255.255.255", 255255255),
        (b"42949672.9.5", None),  # overflow: wraps mod 2**32
        (b"99999.99999.99999", None),  # overflow wrap
        (b"21474836.47.0", None),  # wraps into the negative int32 range
    ]:
        if want is None:
            v = 0
            for ch in s:
                if ch == 0x2E:
                    continue
                v = (v * 10 + (ch - 0x30)) & 0xFFFFFFFF
            want = _to_int32(v)
        cases.append((s, want))
    # Hand-picked errors.
    for s in [
        b"", b".", b"1.2", b"12.34", b"1", b"12", b"1.2.x", b"1.a.2",
        b"v1.2.3", b"1.2.3 ", b"1.2.3\n", b"1.2.3-", b"1.2.3\t",
        b"1.2.3\x00", b"1.2.3\x80", b"a.b.c", b"..a", b"1.2.3.4a",
    ]:
        cases.append((s, None))
    # Random valid: 3-5 dot-separated digit runs (at least two dots).
    while len(cases) < 400:
        runs = [str(rng.randrange(0, 10 ** rng.randrange(1, 4)))
                for _ in range(rng.randrange(3, 6))]
        s = ".".join(runs).encode()
        v = 0
        for ch in s:
            if ch != 0x2E:
                v = (v * 10 + (ch - 0x30)) & 0xFFFFFFFF
        cases.append((s, _to_int32(v)))
    # Random invalid: one dot only, or a bad byte somewhere.
    while len(cases) < 600:
        if rng.random() < 0.5:
            s = (str(rng.randrange(0, 100)) + "." +
                 str(rng.randrange(0, 100))).encode()
        else:
            runs = [str(rng.randrange(0, 100)) for _ in range(3)]
            s = ".".join(runs).encode()
            pos = rng.randrange(len(s))
            bad = rng.choice(b"abxz- _\t\x00\xff")
            s = s[:pos] + bytes([bad]) + s[pos + 1:]
        cases.append((s, None))
    return cases


def _gen_encode_cases(rng):
    _exact_obj(rng, "rng")
    cases = []
    specials = [
        (0, 0, b""), (1, 1, b""), (0xFFFFFFFFFFFFFFFF, 255, b"x"),
        (0, 1, MAGIC), (123456789, 7, b"hello"),
        (2**63, 128, bytes(range(256))),
        (0, 0, MAGIC + b"Trace Version: 1.0.0"),
        (9876543210, 3, b"\x00\xff\x00\xff"),
    ]
    for ts, ty, pl in specials:
        cases.append(Trace(ts, ty, pl))
    while len(cases) < 600:
        ts = rng.choice([0, 1, rng.randrange(2**64), rng.randrange(2**63),
                         0xFFFFFFFFFFFFFFFF])
        ty = rng.choice([0, 1, rng.randrange(256)])
        n = rng.choice([0, 1, 2, 13, 16, 17, 100, rng.randrange(0, 300)])
        pl = bytes(rng.randrange(256) for _ in range(n))
        cases.append(Trace(ts, ty, pl))
    return cases


def _gen_decode_cases(rng, encode_cases):
    _exact_obj(rng, "rng")
    if type(encode_cases) not in (list, tuple):
        raise ValueError("encode_cases must be an exact list or tuple")
    cases = []
    # Valid records from the encode generator (round-trip inputs).
    for tr in encode_cases[:300]:
        cases.append((encode_trace(tr), tr))
    # Records with a LYING length field: decode must ignore it.
    for tr in encode_cases[300:450]:
        raw = bytearray(encode_trace(tr))
        struct.pack_into("<I", raw, 9, (len(tr.payload) + 7) & 0xFFFFFFFF)
        cases.append((bytes(raw), tr))
    for tr in encode_cases[450:500]:
        raw = bytearray(encode_trace(tr))
        struct.pack_into("<I", raw, 9, 0)
        cases.append((bytes(raw), tr))
    # Truncated records: every length 0..12, from a valid record.
    base = encode_trace(Trace(0x0102030405060708, 5, b"payload-bytes"))
    for n in range(0, 13):
        cases.append((base[:n], None))
    # Random payload bytes with random type, correct length field.
    while len(cases) < 600:
        n = rng.randrange(0, 120)
        pl = bytes(rng.randrange(256) for _ in range(n))
        tr = Trace(rng.randrange(2**64), rng.randrange(256), pl)
        cases.append((encode_trace(tr), tr))
    return cases


def _gen_header_cases(rng):
    _exact_obj(rng, "rng")
    cases = []
    # Well-formed headers: type 1, magic payload (plus optional tail).
    for tail in [b"", b"Trace Version: 1.0.0", b"\tTrace Version: 1.0.0",
                 bytes(range(1, 40)), b"X" * 200]:
        cases.append((encode_trace(Trace(0, 1, MAGIC + tail)), True))
    # Wrong type.
    for ty in [0, 2, 3, 7, 255]:
        cases.append((encode_trace(Trace(0, ty, MAGIC)), False))
    # Wrong / short magic.
    for pl in [b"", b"feedcafedeadbee", b"feedcafedeadbeeg",
               b"Feedcafedeadbeef", b"feedcafedeadbeef"[:15] + b"X",
               b"\x00" * 16, b"feedcafedeadbeef" + b"tail"]:
        if pl == b"feedcafedeadbeef" + b"tail":
            cases.append((encode_trace(Trace(0, 1, pl)), True))
        else:
            cases.append((encode_trace(Trace(0, 1, pl)), False))
    # Truncated header records (incoming trace type 0, as the live
    # replayer zeroes it): decode fails, type stays 0 -> header error.
    full = encode_trace(Trace(0, 1, MAGIC))
    for n in range(0, 13):
        cases.append((full[:n], False))
    # Truncated record with an incoming type-1 trace and magic payload:
    # DecodeTrace's kIncomplete status survives (documented edge).
    cases.append((full[:5], "incomplete-survives"))
    # Random: type 1 with random payload (magic match is ~impossible).
    while len(cases) < 600:
        n = rng.randrange(0, 80)
        pl = bytes(rng.randrange(256) for _ in range(n))
        ty = rng.choice([1, 1, rng.randrange(256)])
        cases.append((encode_trace(Trace(rng.randrange(2**64), ty, pl)),
                      pl[:16] == MAGIC and ty == 1))
    return cases


def generate_cases(seed=115):
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    rng = random.Random(seed)
    parse = _gen_parse_cases(rng)
    encode = _gen_encode_cases(rng)
    decode = _gen_decode_cases(rng, encode)
    header = _gen_header_cases(rng)
    return parse, encode, decode, header


def write_cases(path):
    _exact_path_or_text(path, "path")
    parse, encode, decode, header = generate_cases()
    lines = ["kind\tinput_hex\twant"]
    for s, want in parse:
        lines.append("parse_version_str\t" + s.hex() + "\t" +
                     ("ERR" if want is None else str(want)))
    for tr in encode:
        lines.append("encode_trace\t" +
                     f"{tr.timestamp:x}:{tr.type}:{tr.payload.hex()}" + "\t" +
                     encode_trace(tr).hex())
    for data, tr in decode:
        if tr is None:
            lines.append("decode_trace\t" + data.hex() + "\tERR")
        else:
            lines.append("decode_trace\t" + data.hex() + "\t" +
                         f"{tr.timestamp:x}:{tr.type}:{tr.payload.hex()}")
    for data, want in header:
        if want == "incomplete-survives":
            lines.append("decode_header\t" + data.hex() +
                         "\tINCOMPLETE-SURVIVES")
        else:
            lines.append("decode_header\t" + data.hex() + "\t" +
                         ("OK" if want else "ERR"))
    Path(path).write_text("\n".join(lines) + "\n")
    return len(lines) - 1


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-cases", default=None)
    ap.add_argument("--demo", action="store_true")
    args = ap.parse_args(argv)
    if args.write_cases:
        n = write_cases(args.write_cases)
        print(f"wrote {n} cases to {args.write_cases}")
        return 0
    if args.demo:
        tr = Trace(123456789, 1, MAGIC + b"Trace Version: 1.0.0")
        raw = encode_trace(tr)
        print("encoded:", raw.hex())
        back = Trace()
        print("decode:", decode_trace(raw, back), back)
        print("header:", decode_header(raw, Trace()))
        print("version:", parse_version_str(b"1.0.0"))
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
