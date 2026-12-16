#!/usr/bin/env python3
"""Decode captured ELF64-LE .eh_frame FDE extents without executing or disassembling code."""
import argparse
import collections
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

from elf_index import sections, unwind_index

ROOT = Path(__file__).resolve().parents[1]

# Only the encodings observed in the captured nodes are accepted; anything else fails closed.
PCREL_SDATA4 = 0x1b
INDIRECT_PCREL_SDATA4 = 0x9b
AUGMENTATION_CHARS = set('zRPLS')
INT3 = 0xcc
LIMITATIONS = ('An FDE extent is the unwind-described address range, not a validated function boundary. '
               'Split hot/cold parts get separate FDEs and code without unwind data has none. Gap classes are '
               'byte patterns only: other-byte gaps may hold NOP fill, data or code without FDEs. '
               'No component ownership or equivalence is established.')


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
    _exact_set(AUGMENTATION_CHARS, "augmentation chars")
    _exact_pinned(AUGMENTATION_CHARS, "augmentation chars")
    _exact_int(INDIRECT_PCREL_SDATA4, "indirect pcrel sdata4", 1 << 512, -(1 << 512))
    _exact_int(INT3, "int3", 1 << 512, -(1 << 512))
    _exact_str(LIMITATIONS, "limitations")
    _exact_int(PCREL_SDATA4, "pcrel sdata4", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")

def uleb(data, pos, end):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    result = shift = 0
    while True:
        if pos >= end or shift > 63:
            raise ValueError('Truncated or oversized ULEB128')
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            if result >= 1 << 64:
                raise ValueError('Oversized ULEB128')
            return result, pos


def sleb(data, pos, end):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    result = shift = 0
    while True:
        if pos >= end or shift > 63:
            raise ValueError('Truncated or oversized SLEB128')
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            value = result - (1 << shift) if byte & 0x40 else result
            if not -(1 << 63) <= value < 1 << 63:
                raise ValueError('Oversized SLEB128')
            return value, pos


def sdata4(data, pos, end):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    if pos + 4 > end:
        raise ValueError('Truncated encoded pointer')
    return struct.unpack_from('<i', data, pos)[0], pos + 4


def pcrel(data, pos, end, base_va, offset_base):
    """Apply a DW_EH_PE_pcrel|sdata4 value; a raw zero is a null pointer, as in libgcc."""
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    _exact_int(offset_base, "offset_base", 1 << 512, -(1 << 512))
    raw, after = sdata4(data, pos, end)
    return (None if raw == 0 else base_va + pos - offset_base + raw), after


def parse_cie(data, start, body, end, va, base):
    _exact_image_data(data, "data")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(body, "body", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    if body >= end:
        raise ValueError(f'Truncated CIE record at {va + start - base:#x}')
    version = data[body]
    if version != 1:
        raise ValueError(f'Unsupported CIE version {version} at {va + start - base:#x}')
    terminator = data.find(b'\0', body + 1, end)
    if terminator < 0:
        raise ValueError('Unterminated CIE augmentation')
    try:
        augmentation = data[body + 1:terminator].decode('ascii')
    except UnicodeDecodeError:
        raise ValueError(f'Unsupported CIE augmentation {data[body + 1:terminator]!r}; do not guess')
    if (not augmentation.startswith('z') or set(augmentation) - AUGMENTATION_CHARS
            or len(set(augmentation)) != len(augmentation)):
        raise ValueError(f'Unsupported CIE augmentation {augmentation!r}; do not guess')
    pos = terminator + 1
    code_align, pos = uleb(data, pos, end)
    data_align, pos = sleb(data, pos, end)
    if pos >= end:
        raise ValueError('Truncated CIE')
    pos += 1  # Version 1 return-address register is one byte.
    aug_length, pos = uleb(data, pos, end)
    aug_end = pos + aug_length
    if aug_end > end:
        raise ValueError('CIE augmentation data outside record')
    cie = {'va': va + start - base, 'augmentation': augmentation, 'code_align': code_align,
           'data_align': data_align, 'fde_encoding': None, 'lsda_encoding': None, 'personality_slot': None}
    for char in augmentation[1:]:
        if char == 'S':
            continue
        if pos >= aug_end:
            raise ValueError('Truncated CIE augmentation data')
        encoding = data[pos]
        pos += 1
        if char == 'R':
            if encoding != PCREL_SDATA4:
                raise ValueError(f'Unsupported FDE pointer encoding {encoding:#x}')
            cie['fde_encoding'] = encoding
        elif char == 'L':
            if encoding != PCREL_SDATA4:
                raise ValueError(f'Unsupported LSDA encoding {encoding:#x}')
            cie['lsda_encoding'] = encoding
        else:  # 'P': record the indirect slot address; never dereference it.
            if encoding != INDIRECT_PCREL_SDATA4:
                raise ValueError(f'Unsupported personality encoding {encoding:#x}')
            cie['personality_slot'], pos = pcrel(data, pos, aug_end, va, base)
    if pos != aug_end:
        raise ValueError('CIE augmentation length mismatch')
    if cie['fde_encoding'] is None:
        raise ValueError('CIE lacks an R pointer encoding; do not guess')
    return cie


def eh_frame_records(data, secs=None):
    """Return CIEs keyed by VA and FDEs in section order from a captured .eh_frame."""
    _exact_image_data(data, "data")
    if secs is not None:
        _exact_list(secs, "secs")
        for _sec in secs:
            _exact_dict(_sec, "secs entry")
    secs = secs or sections(data)
    frames = [s for s in secs if s['name'] == '.eh_frame']
    if len(frames) > 1:
        raise ValueError('Duplicate section: .eh_frame')
    frame = frames[0] if frames else None
    if frame is None or frame['type'] == 8:
        raise ValueError('No .eh_frame contents')
    base, limit, va = frame['offset'], frame['offset'] + frame['size'], frame['address']
    cies, fdes, pos, terminated = {}, [], base, False
    while pos < limit:
        if pos + 4 > limit:
            raise ValueError('Truncated .eh_frame length')
        length = struct.unpack_from('<I', data, pos)[0]
        if length == 0:
            terminated = True
            if any(data[pos + 4:limit]):
                raise ValueError('Non-zero bytes after .eh_frame terminator')
            break
        if length == 0xffffffff:
            raise ValueError('64-bit DWARF .eh_frame records are unsupported; do not guess')
        body, end = pos + 8, pos + 4 + length
        if length < 4 or end > limit:
            raise ValueError(f'.eh_frame record outside section at {va + pos - base:#x}')
        cie_delta = struct.unpack_from('<I', data, pos + 4)[0]
        if cie_delta == 0:
            cie = parse_cie(data, pos, body, end, va, base)
            cies[cie['va']] = cie
        else:
            cie_va = va + pos + 4 - base - cie_delta
            cie = cies.get(cie_va)
            if cie is None:
                raise ValueError(f'FDE at {va + pos - base:#x} names no preceding CIE')
            begin, after = pcrel(data, body, end, va, base)
            if begin is None:
                raise ValueError(f'FDE at {va + pos - base:#x} has a null start')
            pc_range, after = sdata4(data, after, end)
            if pc_range < 0:
                raise ValueError('Negative FDE range')
            lsda = None
            aug_length, after = uleb(data, after, end)
            aug_end = after + aug_length
            if aug_end > end:
                raise ValueError('FDE augmentation data outside record')
            if cie['lsda_encoding'] is not None:
                lsda, after = pcrel(data, after, aug_end, va, base)
            if after != aug_end:
                raise ValueError('FDE augmentation length mismatch')
            fdes.append({'fde': va + pos - base, 'cie': cie_va, 'start': begin, 'end': begin + pc_range, 'lsda': lsda})
        pos = end
    if not terminated:
        raise ValueError('.eh_frame lacks a zero terminator')
    return cies, fdes


def is_int3_fill(data, section, start, end):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    offset = section['offset'] + start - section['address']
    return data[offset:offset + end - start].count(INT3) == end - start


def fde_extents(data):
    _exact_image_data(data, "data")
    _exact_tables()
    secs, table = unwind_index(data)
    cies, fdes = eh_frame_records(data, secs)
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    header = next(s for s in secs if s['name'] == '.eh_frame_hdr')
    frame_ptr = header['address'] + 4 + struct.unpack_from('<i', data, header['offset'] + 4)[0]
    if frame_ptr != frame['address']:
        raise ValueError('.eh_frame_hdr eh_frame_ptr does not name .eh_frame')
    # SHT_NOBITS sections have no file contents, so an executable one cannot
    # back FDE extents or gap byte classification (cf. elf_index.unwind_index).
    executable = [s for s in secs if s['type'] != 8 and s['flags'] & 4 and s['size']]
    except_tables = [s for s in secs if s['name'] == '.gcc_except_table']
    if len(except_tables) > 1:
        raise ValueError('Duplicate section: .gcc_except_table')
    except_table = except_tables[0] if except_tables else None
    by_va = {f['fde']: f for f in fdes}
    if len(by_va) != len(fdes):
        raise ValueError('Duplicate FDE record addresses')
    referenced, start_mismatch = set(), 0
    for row in table:
        fde = by_va.get(row['fde'])
        if fde is None:
            raise ValueError(f"Unwind table entry {row['index']} does not name an FDE record")
        if row['fde'] in referenced:
            raise ValueError(f"FDE {row['fde']:#x} is indexed more than once")
        referenced.add(row['fde'])
        start_mismatch += row['start'] != fde['start']
        fde['index'], fde['next_index_upper_bound'] = row['index'], row['next_index_upper_bound']
    counts = collections.Counter()
    for fde in fdes:
        section = next((s for s in executable if s['address'] <= fde['start'] < s['address'] + s['size']), None)
        if section is None:
            raise ValueError(f"FDE start outside executable sections: {fde['start']:#x}")
        fde['section'] = section['name']
        counts['extent_crosses_section_end'] += fde['end'] > section['address'] + section['size']
        counts['zero_length'] += fde['end'] == fde['start']
        if fde['lsda'] is not None:
            counts['with_lsda'] += 1
            if except_table is None or not except_table['address'] <= fde['lsda'] < except_table['address'] + except_table['size']:
                counts['lsda_outside_gcc_except_table'] += 1
        if 'index' in fde:
            counts['end_equals_next_index_upper_bound'] += fde['end'] == fde['next_index_upper_bound']
            counts['end_exceeds_next_index_upper_bound'] += fde['end'] > fde['next_index_upper_bound']
    ordered = sorted(fdes, key=lambda f: (f['start'], f['end'], f['fde']))
    for previous, current in zip(ordered, ordered[1:]):
        counts['duplicate_start'] += current['start'] == previous['start']
    # Sweep each section with the running covered end, so nested or overlapping
    # extents never produce a false gap or double-counted coverage.
    gaps, gap_counts, covered = [], collections.Counter(), collections.Counter()
    edges = {}
    for section in executable:
        name, lower, upper = section['name'], section['address'], section['address'] + section['size']
        inside = [f for f in ordered if f['section'] == name]
        reach = None  # Running maximum covered end within this section.
        for fde in inside:
            if reach is None:
                reach = fde['start']
            elif fde['start'] < reach:
                counts['starts_inside_earlier_extent'] += 1
            elif fde['start'] > reach:
                int3 = is_int3_fill(data, section, reach, fde['start'])
                gaps.append({'start': reach, 'end': fde['start'], 'section': name, 'int3_only': int3})
                kind = 'int3_only' if int3 else 'other_bytes'
                gap_counts[f'{kind}_gaps'] += 1
                gap_counts[f'{kind}_bytes'] += fde['start'] - reach
            end = min(fde['end'], upper)
            covered[name] += max(0, end - max(fde['start'], reach))
            reach = max(reach, end)
        edges[name] = ((inside[0]['start'] - lower, upper - reach) if inside else (section['size'], 0))
    summary = {
        'binary_sha256': hashlib.sha256(data).hexdigest(),
        'cie_records': len(cies),
        'cie_augmentations': dict(sorted(collections.Counter(c['augmentation'] for c in cies.values()).items())),
        'fde_records': len(fdes),
        'unwind_table_entries': len(table),
        'fde_records_not_in_unwind_table': len(fdes) - len(referenced),
        'unwind_start_differs_from_fde_start': start_mismatch,
        'unique_fde_starts': len({f['start'] for f in fdes}),
        **{k: counts[k] for k in ['duplicate_start', 'zero_length', 'starts_inside_earlier_extent', 'extent_crosses_section_end',
                                  'end_equals_next_index_upper_bound', 'end_exceeds_next_index_upper_bound',
                                  'with_lsda', 'lsda_outside_gcc_except_table']},
        'same_section_gaps': {k: gap_counts[k] for k in ['int3_only_gaps', 'int3_only_bytes', 'other_bytes_gaps', 'other_bytes_bytes']},
        'executable_sections': {s['name']: {'section_bytes': s['size'], 'fde_covered_bytes': covered[s['name']],
                                            'bytes_before_first_fde': edges[s['name']][0],
                                            'bytes_after_last_fde': edges[s['name']][1]}
                                for s in executable},
        'limitations': LIMITATIONS,
    }
    return summary, ordered, gaps


def generate(binary, prefix, *, expected_count=None, expected_artifact=None):
    _exact_path(binary, "binary")
    _exact_path(prefix, "prefix")
    if expected_count is not None:
        _exact_int(expected_count, "expected_count", 1 << 512, -(1 << 512))
    if expected_artifact is not None:
        _exact_dict(expected_artifact, "expected_artifact")
    _exact_tables()
    data = binary.read_bytes()
    if expected_artifact is not None and (len(data) != expected_artifact['size']
            or hashlib.sha256(data).hexdigest() != expected_artifact['sha256']):
        raise ValueError(f'Artifact size/SHA-256 mismatch: {binary}')
    summary, ordered, gaps = fde_extents(data)
    if expected_count is not None and summary['unwind_table_entries'] != expected_count:
        raise ValueError('Parsed unwind count differs from retained inventory')
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with prefix.with_suffix('.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['start_va', 'end_va', 'size', 'section', 'fde_va', 'cie_va', 'lsda_va', 'unwind_index'])
        for f in ordered:
            writer.writerow([hex(f['start']), hex(f['end']), f['end'] - f['start'], f['section'], hex(f['fde']),
                             hex(f['cie']), '' if f['lsda'] is None else hex(f['lsda']), f.get('index', '')])
    with prefix.with_name(prefix.name + '-gaps.tsv').open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['start_va', 'end_va', 'size', 'section', 'int3_only'])
        for g in gaps:
            writer.writerow([hex(g['start']), hex(g['end']), g['end'] - g['start'], g['section'], str(g['int3_only']).lower()])
    prefix.with_suffix('.json').write_bytes((json.dumps(summary, indent=2) + '\n').encode())
    return summary


def _unique_object(pairs):
    if type(pairs) not in (list, tuple):
        raise ValueError("pairs must be an exact list or tuple")
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f'Duplicate key in inventory input: {key}')
        out[key] = value
    return out


def load_inventory(path):
    _exact_path_or_text(path, "path")
    return json.loads(Path(path).read_text(), object_pairs_hook=_unique_object)


def main():
    _exact_tables()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--release', choices=['115'], required=True)
    p.add_argument('--output-dir', type=Path, default=ROOT / 'work/index')
    args = p.parse_args()
    from artifacts import check, manifest_item
    rel = f'artifacts/node/{args.release}/hl-node'
    inventory = f'research/imported/hl-node-{args.release}.inventory.json'
    prefix = f'node-{args.release}-fde'
    item = manifest_item(ROOT, rel)
    check(ROOT / rel, item)
    expected = load_inventory(ROOT / inventory)['fde_count_eh_frame_hdr']
    if type(expected) is not int or expected < 0:
        raise ValueError('Invalid retained unwind count')
    summary = generate(ROOT / rel, args.output_dir / prefix,
                       expected_count=expected, expected_artifact=item)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as error:
        print(f'fde_extents: {error}', file=sys.stderr)
        raise SystemExit(1)
