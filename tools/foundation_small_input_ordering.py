#!/usr/bin/env python3
"""Re-derive the node #115 RE-011 small-input ordering evidence from bytes.

The helper window 0x26ce540..0x26ce5ec is read from the pinned target
artifacts/node/115/hl-node in place. This checker never executes or copies the
target and never writes to artifacts/. It re-derives the caller call site, the
window digest, the comparison instruction bytes, the 32-byte record stride and
an independent unsigned 128-bit comparison/sort model. The byte-backed
values derived from the target are compared with the recorded evidence; fixed
values (the FDE pc limits and the 24/32-byte movement widths) are checked
against the recorded constants.

Limit: the recorded FDE pc_start/pc_end are compared with the window constants
and are not re-parsed from .eh_frame here. This packet retains no frames.txt, so
the FDE extent is a recorded readelf value and is not re-derived by this checker.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032
PACKET_REL = "research/work-items/RE-011-node115-small-input-ordering"
HELPER_ENTRY = 0x26CE540
HELPER_END = 0x26CE5EC
WINDOW_START = HELPER_ENTRY
WINDOW_END = HELPER_END
CALLER_CALL = 0x2A2121D
CALL_TARGET = HELPER_ENTRY
STRIDE_BYTES = 32
HELD_WRITE_BYTES = 24
CMP_FAMILY = (0x38, 0x39, 0x3A, 0x3B)
SBB_FAMILY = (0x18, 0x19, 0x1A, 0x1B)
PREFIXES = (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3)
SITE_KINDS = ("read", "write", "step")
FDE_LIMIT = (
    "FDE pc limits are compared with the recorded window constants; this checker "
    "does not re-parse .eh_frame. No frames.txt is retained in this packet."
)


class CheckError(AssertionError):
    """Raised when a recorded value disagrees with the pinned target bytes."""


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
    _exact_int(CALLER_CALL, "caller call", 1 << 512, -(1 << 512))
    _exact_int(CALL_TARGET, "call target", 1 << 512, -(1 << 512))
    _exact_tuple(CMP_FAMILY, "cmp family")
    _exact_pinned(CMP_FAMILY, "cmp family")
    _exact_str(FDE_LIMIT, "fde limit")
    _exact_int(HELD_WRITE_BYTES, "held write bytes", 1 << 512, -(1 << 512))
    _exact_int(HELPER_END, "helper end", 1 << 512, -(1 << 512))
    _exact_int(HELPER_ENTRY, "helper entry", 1 << 512, -(1 << 512))
    _exact_str(PACKET_REL, "packet rel")
    _exact_tuple(PREFIXES, "prefixes")
    _exact_pinned(PREFIXES, "prefixes")
    _exact_tuple(SBB_FAMILY, "sbb family")
    _exact_pinned(SBB_FAMILY, "sbb family")
    _exact_tuple(SITE_KINDS, "site kinds")
    _exact_pinned(SITE_KINDS, "site kinds")
    _exact_int(STRIDE_BYTES, "stride bytes", 1 << 512, -(1 << 512))
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_int(WINDOW_END, "window end", 1 << 512, -(1 << 512))
    _exact_int(WINDOW_START, "window start", 1 << 512, -(1 << 512))

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise CheckError(message)


def digest(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def as_int(value):
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    if isinstance(value, int):
        return value
    return int(value, 16)


def hexdump(label, base, buf, width=16):
    _exact_str(label, "label")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_image_data(buf, "buf")
    _exact_int(width, "width", 1 << 512, -(1 << 512))
    lines = []
    for offset in range(0, len(buf), width):
        chunk = buf[offset:offset + width]
        text = " ".join("%02x" % byte for byte in chunk)
        lines.append("%s 0x%08x  %s" % (label, base + offset, text))
    return lines


def load_segments(data):
    _exact_image_data(data, "data")
    require(data[:4] == b"\x7fELF", "target is not an ELF image")
    require(data[4] == 2 and data[5] == 1, "target is not ELF64 little-endian")
    phoff = struct.unpack_from("<Q", data, 0x20)[0]
    phentsize = struct.unpack_from("<H", data, 0x36)[0]
    phnum = struct.unpack_from("<H", data, 0x38)[0]
    require(phentsize >= 56 and phnum > 0, "unexpected program header table")
    segments = []
    for index in range(phnum):
        offset = phoff + index * phentsize
        fields = struct.unpack_from("<IIQQQQQQ", data, offset)
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, _memsz, _align = fields
        if p_type == 1:
            segments.append((p_offset, p_vaddr, p_filesz))
    require(segments, "target has no file-backed PT_LOAD segment")
    return segments


def read_va(data, segments, va, length):
    _exact_image_data(data, "data")
    if type(segments) not in (list, tuple):
        raise ValueError("segments must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    for p_offset, p_vaddr, p_filesz in segments:
        if p_vaddr <= va and va + length <= p_vaddr + p_filesz:
            start = p_offset + (va - p_vaddr)
            return data[start:start + length]
    raise CheckError("VA 0x%x..0x%x is not file-backed" % (va, va + length))


def skip_prefixes(buf, offset):
    _exact_image_data(buf, "buf")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    index = offset
    rex = None
    while index < len(buf):
        byte = buf[index]
        if byte in PREFIXES:
            index += 1
            continue
        if 0x40 <= byte <= 0x4F:
            rex = byte
            index += 1
            continue
        break
    require(index < len(buf), "truncated instruction at window offset 0x%x" % offset)
    return rex, index


def operand_bits(rex):
    _exact_int(rex, "rex", 1 << 512, -(1 << 512))
    if rex is not None and (rex & 0x08):
        return 64
    return 32


def inspect_comparison(window, base_va, cmp_va, sbb_va, jae_va):
    """Derive the cmp/sbb/jae comparison pattern from the window bytes."""
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    _exact_int(cmp_va, "cmp_va", 1 << 512, -(1 << 512))
    _exact_int(sbb_va, "sbb_va", 1 << 512, -(1 << 512))
    _exact_int(jae_va, "jae_va", 1 << 512, -(1 << 512))
    cmp_off = cmp_va - base_va
    sbb_off = sbb_va - base_va
    jae_off = jae_va - base_va
    for name, value in (("cmp", cmp_off), ("sbb", sbb_off), ("jae", jae_off)):
        require(0 <= value < len(window), "%s site is outside the window" % name)
    rex_cmp, cmp_index = skip_prefixes(window, cmp_off)
    rex_sbb, sbb_index = skip_prefixes(window, sbb_off)
    rex_jae, jae_index = skip_prefixes(window, jae_off)
    cmp_opcode = window[cmp_index]
    sbb_opcode = window[sbb_index]
    jae_opcode = window[jae_index]
    require(cmp_opcode in CMP_FAMILY, "cmp site opcode 0x%02x is not CMP r/m" % cmp_opcode)
    require(sbb_opcode in SBB_FAMILY, "sbb site opcode 0x%02x is not SBB r/m" % sbb_opcode)
    width_bits = operand_bits(rex_cmp)
    require(operand_bits(rex_sbb) == width_bits,
            "cmp and sbb do not use the same operand width")
    if jae_opcode == 0x73:
        require(jae_index + 1 < len(window), "truncated short jae")
        displacement = struct.unpack_from("<b", window, jae_index + 1)[0]
        size = 2
    elif jae_opcode == 0x0F and jae_index + 1 < len(window) and window[jae_index + 1] == 0x83:
        require(jae_index + 5 < len(window), "truncated near jae")
        displacement = struct.unpack_from("<i", window, jae_index + 2)[0]
        size = 6
    else:
        raise CheckError("jae site opcode 0x%02x is not JAE/JNB" % jae_opcode)
    target = jae_va + (jae_index - jae_off) + size + displacement
    return {
        "cmp_index": cmp_index,
        "sbb_index": sbb_index,
        "jae_index": jae_index,
        "cmp_opcode": cmp_opcode,
        "sbb_opcode": sbb_opcode,
        "jae_opcode": jae_opcode,
        "operand_width_bits": width_bits * 2,
        "jae_target": target,
    }


def inspect_back_edge(window, base_va, va):
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    offset = va - base_va
    require(0 <= offset < len(window), "back edge is outside the window")
    _rex, index = skip_prefixes(window, offset)
    opcode = window[index]
    require(opcode in (0x72, 0x73, 0x74, 0x75, 0x76, 0x7C, 0x7D, 0x7E, 0x7F, 0xEB),
            "back edge opcode 0x%02x is not a short backward branch" % opcode)
    require(index + 1 < len(window), "truncated short branch")
    displacement = struct.unpack_from("<b", window, index + 1)[0]
    target = va + (index - offset) + 2 + displacement
    require(target < va, "branch at 0x%x does not point backward" % va)
    return target


def decode_stride_shift(raw):
    """Decode a `shl r64, imm8` instruction and return its byte stride."""
    _exact_image_data(raw, "raw")
    require(len(raw) == 4, "stride site is not a four-byte shift instruction")
    require(raw[0] == 0x48, "stride site does not carry the REX.W prefix")
    require(raw[1] == 0xC1, "stride site is not a shift with an 8-bit immediate")
    modrm = raw[2]
    require((modrm >> 6) == 3, "stride shift does not use a register operand")
    require(((modrm >> 3) & 7) == 4, "stride shift is not SHL")
    shift = raw[3]
    require(shift < 64, "stride shift amount is outside the 64-bit range")
    return 1 << shift


def validate_stride(window, base_va, sites):
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    if type(sites) not in (list, tuple):
        raise ValueError("sites must be an exact list or tuple")
    seen = []
    for site in sites:
        va = as_int(site["va"])
        raw = bytes.fromhex(site["bytes_hex"])
        offset = va - base_va
        require(0 <= offset and offset + len(raw) <= len(window),
                "stride site 0x%x is outside the window" % va)
        require(window[offset:offset + len(raw)] == raw,
                "stride site 0x%x bytes differ from the target" % va)
        stride = decode_stride_shift(raw)
        require(stride == STRIDE_BYTES,
                "stride site 0x%x shifts by %d bytes, not %d" % (va, stride, STRIDE_BYTES))
        seen.append(va)
    require(seen, "no stride site is recorded")
    return seen


def validate_record_sites(window, base_va, sites):
    _exact_int(window, "window", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    if type(sites) not in (list, tuple):
        raise ValueError("sites must be an exact list or tuple")
    spans = []
    for site in sites:
        va = as_int(site["va"])
        raw = bytes.fromhex(site["bytes_hex"])
        offset = va - base_va
        require(0 <= offset and offset + len(raw) <= len(window),
                "record site 0x%x is outside the window" % va)
        require(window[offset:offset + len(raw)] == raw,
                "record site 0x%x bytes differ from the target" % va)
        require(site["kind"] in SITE_KINDS,
                "record site 0x%x kind is not read/write/step" % va)
        spans.append((va, va + len(raw)))
    require(spans, "no record site is recorded")
    return spans


def compare_u128(hi_a, lo_a, hi_b, lo_b):
    _exact_int(hi_a, "hi_a", 1 << 512, -(1 << 512))
    _exact_int(lo_a, "lo_a", 1 << 512, -(1 << 512))
    _exact_int(hi_b, "hi_b", 1 << 512, -(1 << 512))
    _exact_int(lo_b, "lo_b", 1 << 512, -(1 << 512))
    left = (hi_a << 64) | lo_a
    right = (hi_b << 64) | lo_b
    if left < right:
        return -1
    if left > right:
        return 1
    return 0


def stable_insertion_order(records):
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    ordered = []
    for record in records:
        position = len(ordered)
        while position > 0:
            previous = ordered[position - 1]
            if compare_u128(previous[0], previous[1], record[0], record[1]) <= 0:
                break
            position -= 1
        ordered.insert(position, record)
    return [record[2] for record in ordered]


def expect_rejected(label, func):
    _exact_str(label, "label")
    if type(func) is bool or type(func) is float or (isinstance(func, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(func) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("func must be exact")
    try:
        func()
    except CheckError:
        return
    raise CheckError("corruption control not detected: %s" % label)


def check(root, evidence_path, out=print):
    _exact_path_or_text(root, "root")
    _exact_path_or_text(evidence_path, "evidence_path")
    if type(out) is bool or type(out) is float or (isinstance(out, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(out) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("out must be exact")
    _exact_tables()
    target_path = root / TARGET_REL
    require(target_path.is_file(), "pinned target is missing: %s" % target_path)
    data = target_path.read_bytes()
    require(len(data) == TARGET_SIZE, "target size %d is not %d" % (len(data), TARGET_SIZE))
    require(digest(data) == TARGET_SHA256, "target SHA-256 is not the pinned node #115 digest")
    segments = load_segments(data)
    window = read_va(data, segments, WINDOW_START, WINDOW_END - WINDOW_START)
    callsite = read_va(data, segments, CALLER_CALL, 5)
    for line in hexdump("window", WINDOW_START, window):
        out(line)
    out("caller 0x%08x  %s" % (CALLER_CALL, " ".join("%02x" % byte for byte in callsite)))
    out("window length %d, sha256 %s" % (len(window), digest(window)))
    out("LIMIT: " + FDE_LIMIT)

    require(evidence_path.is_file(), "packet evidence file is missing: %s" % evidence_path)
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))

    identity = evidence["target"]
    require(as_int(identity["sha256"]) if False else identity["sha256"] == TARGET_SHA256,
            "recorded target digest differs from the pinned digest")
    require(identity["size"] == TARGET_SIZE, "recorded target size differs")

    fde = evidence["fde"]
    require(as_int(fde["pc_start"]) == WINDOW_START, "recorded FDE start differs")
    require(as_int(fde["pc_end"]) == WINDOW_END, "recorded FDE end differs")
    require(fde["index"] == "0009c51c", "recorded FDE index differs")
    require(fde.get("derivation") == "recorded-readelf",
            "recorded FDE derivation is not the explicit recorded-readelf limitation")
    out("FDE limits 0x%x..0x%x from recorded readelf decode (not re-parsed here)" % (WINDOW_START, WINDOW_END))

    caller = evidence["caller"]
    require(as_int(caller["call_va"]) == CALLER_CALL, "recorded call site differs")
    require(bytes.fromhex(caller["bytes_hex"]) == callsite, "call site bytes differ")
    require(callsite[0] == 0xE8, "call site is not a direct relative call")
    relative = struct.unpack_from("<i", callsite, 1)[0]
    target_va = CALLER_CALL + 5 + relative
    require(target_va == CALL_TARGET, "call target 0x%x is not the helper entry" % target_va)
    require(as_int(caller["call_target"]) == target_va, "recorded call target differs")

    recorded_window = evidence["window"]
    require(as_int(recorded_window["start"]) == WINDOW_START, "recorded window start differs")
    require(as_int(recorded_window["end"]) == WINDOW_END, "recorded window end differs")
    require(recorded_window["length"] == len(window), "recorded window length differs")
    require(recorded_window["sha256"] == digest(window), "recorded window digest differs")
    require(recorded_window["stride_bytes"] == STRIDE_BYTES, "recorded stride is not 32")

    comparison = evidence["comparison"]
    cmp_va = as_int(comparison["cmp"]["va"])
    sbb_va = as_int(comparison["sbb"]["va"])
    jae_va = as_int(comparison["jae"]["va"])
    for name, va in (("cmp", cmp_va), ("sbb", sbb_va), ("jae", jae_va)):
        raw = bytes.fromhex(comparison[name]["bytes_hex"])
        offset = va - WINDOW_START
        require(0 <= offset and offset + len(raw) <= len(window),
                "%s site 0x%x is outside the window" % (name, va))
        require(window[offset:offset + len(raw)] == raw,
                "%s site 0x%x bytes differ from the target" % (name, va))
    derived = inspect_comparison(window, WINDOW_START, cmp_va, sbb_va, jae_va)
    require(derived["operand_width_bits"] == comparison["operand_width_bits"],
            "derived operand width %d differs from the record" % derived["operand_width_bits"])
    require(as_int(comparison["jae"]["target"]) == derived["jae_target"],
            "derived jae target 0x%x differs from the record" % derived["jae_target"])
    require(derived["jae_target"] < jae_va,
            "jae does not branch backward to the outer loop head")
    require(WINDOW_START <= derived["jae_target"] < WINDOW_END,
            "jae target leaves the helper")
    require(derived["jae_target"] < cmp_va,
            "jae target does not precede the comparison")

    back = evidence["loop"]["back_branch"]
    back_va = as_int(back["va"])
    back_raw = bytes.fromhex(back["bytes_hex"])
    back_offset = back_va - WINDOW_START
    require(0 <= back_offset and back_offset + len(back_raw) <= len(window),
            "back branch is outside the window")
    require(window[back_offset:back_offset + len(back_raw)] == back_raw,
            "back branch bytes differ from the target")
    back_target = inspect_back_edge(window, WINDOW_START, back_va)
    require(back_target == as_int(back["target"]), "derived back edge target differs")
    require(cmp_va < back_target < back_va,
            "back edge does not return to the inner insertion loop after the outer comparison")
    inner = evidence["loop"]["inner_comparison"]
    for name, family in (("cmp", CMP_FAMILY), ("sbb", SBB_FAMILY)):
        site = inner[name]
        site_va = as_int(site["va"])
        site_raw = bytes.fromhex(site["bytes_hex"])
        site_offset = site_va - WINDOW_START
        require(0 <= site_offset and site_offset + len(site_raw) <= len(window),
                "inner %s site 0x%x is outside the window" % (name, site_va))
        require(window[site_offset:site_offset + len(site_raw)] == site_raw,
                "inner %s site 0x%x bytes differ from the target" % (name, site_va))
        require(back_target <= site_va < back_va,
                "inner %s site 0x%x is outside the inner insertion loop" % (name, site_va))
        _site_rex, site_index = skip_prefixes(window, site_offset)
        site_opcode = window[site_index]
        require(site_opcode in family,
                "inner %s site 0x%x opcode 0x%02x is not a %s" %
                (name, site_va, site_opcode, name.upper()))

    records = evidence["records"]
    require(records["stride_bytes"] == STRIDE_BYTES, "record stride is not 32")
    require(records["moved_span_bytes"] == STRIDE_BYTES,
            "vector move span is not one complete 32-byte record")
    require(records["held_write_bytes"] == HELD_WRITE_BYTES,
            "final held-record write is not the three qwords (24 bytes)")
    require(records["held_write_bytes"] < records["moved_span_bytes"],
            "held-record write does not leave the fourth qword unwritten")
    validate_stride(window, WINDOW_START, evidence["stride"]["sites"])
    validate_record_sites(window, WINDOW_START, records["sites"])

    model = evidence["model"]
    pairs = model["pairs"]
    require(len(pairs) >= 5, "fewer than five boundary pairs are recorded")
    for pair in pairs:
        hi_a, lo_a, hi_b, lo_b, relation = pair
        derived_relation = compare_u128(hi_a, lo_a, hi_b, lo_b)
        require(derived_relation == relation,
                "model relation for (%d,%d)/(%d,%d) is not %d" % (hi_a, lo_a, hi_b, lo_b, relation))
    stability = model["stability"]
    derived_order = stable_insertion_order([tuple(item) for item in stability["records"]])
    require(derived_order == stability["order"],
            "stable insertion order %r differs from the record" % (derived_order,))

    mutated = bytearray(window)
    mutated[derived["cmp_index"]] ^= 0xFF
    expect_rejected("cmp opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    mutated = bytearray(window)
    mutated[derived["sbb_index"]] ^= 0xFF
    expect_rejected("sbb opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    mutated = bytearray(window)
    mutated[derived["jae_index"]] = 0x90
    expect_rejected("jae opcode",
                    lambda: inspect_comparison(bytes(mutated), WINDOW_START, cmp_va, sbb_va, jae_va))
    first_stride = evidence["stride"]["sites"][0]
    stride_offset = as_int(first_stride["va"]) - WINDOW_START
    mutated = bytearray(window)
    mutated[stride_offset + len(bytes.fromhex(first_stride["bytes_hex"])) - 1] = 0x21
    expect_rejected("stride immediate",
                    lambda: validate_stride(bytes(mutated), WINDOW_START, evidence["stride"]["sites"]))
    bad_stride = bytearray(bytes.fromhex(first_stride["bytes_hex"]))
    bad_stride[-1] = 0x21
    expect_rejected("stride shift amount",
                    lambda: require(decode_stride_shift(bytes(bad_stride)) == STRIDE_BYTES,
                                    "mutated stride shift still yields 32 bytes"))
    mutated_call = bytearray(callsite)
    mutated_call[1] ^= 0x01
    mutated_relative = struct.unpack_from("<i", mutated_call, 1)[0]
    expect_rejected("call displacement",
                    lambda: require(CALLER_CALL + 5 + mutated_relative == CALL_TARGET,
                                    "mutated call displacement still resolves to the helper"))

    require(digest(data) == TARGET_SHA256, "target bytes changed during the check")
    out("comparison width %d bits, jae target 0x%08x" % (derived["operand_width_bits"], derived["jae_target"]))
    return derived


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".")
    parser.add_argument("--evidence", default=None)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    evidence_path = Path(args.evidence) if args.evidence else root / PACKET_REL / "evidence.json"
    try:
        check(root, evidence_path)
    except CheckError as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1
    print("PASS: small-input ordering packet re-derived from the pinned target")
    return 0


if __name__ == "__main__":
    sys.exit(main())
