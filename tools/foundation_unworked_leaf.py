#!/usr/bin/env python3
"""Offline checker for the node #115 .eh_frame window census packet.

Reads artifacts/node/115/hl-node in place; the captured binary is never
executed, copied or relocated. The ELF section table and every .eh_frame
CIE/FDE record are parsed from the pinned bytes without binutils. The FDE
census of the declared .text window, the smallest complete function in that
window and its body digest are re-derived from those bytes, and the recorded
evidence.json block must equal the derived block exactly. window.txt objdump
bytes are checked against the target bytes as well.
"""
import argparse
import hashlib
import json
import os
import re
import struct

TARGET_REL = os.path.join("artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = os.path.join("research", "work-items", "RE-001-node115-unworked-leaf")
WINDOW_LO = 0x1A00000
WINDOW_HI = 0x1A40000
LEAF_LIMIT = 120
FORMAT_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
ADDR_LINE = re.compile("^\\s*([0-9a-f]+):\\s+((?:[0-9a-f]{2}\\s+)+)")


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
    if type(ADDR_LINE).__name__ != "Pattern":
        raise ValueError("addr line must be an exact pattern")
    _exact_dict(FORMAT_SIZE, "format size")
    _exact_pinned(FORMAT_SIZE, "format size")
    _exact_int(LEAF_LIMIT, "leaf limit", 1 << 512, -(1 << 512))
    _exact_str(PACKET_REL, "packet rel")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(WINDOW_HI, "window hi", 1 << 512, -(1 << 512))
    _exact_int(WINDOW_LO, "window lo", 1 << 512, -(1 << 512))

def blob_sha256(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def uleb(data, pos):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated uleb128")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise ValueError("uleb128 overflow")


def sleb(data, pos):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated sleb128")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                value -= 1 << shift
            return value, pos
        if shift > 63:
            raise ValueError("sleb128 overflow")


def read_encoded(data, pos, encoding, field_va):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    _exact_int(field_va, "field_va", 1 << 512, -(1 << 512))
    if encoding == 0xFF:
        raise ValueError("DW_EH_PE_omit carries no value")
    fmt = encoding & 0x0F
    app = encoding & 0x70
    if fmt == 0x01:
        value, pos = uleb(data, pos)
    elif fmt == 0x09:
        value, pos = sleb(data, pos)
    elif fmt in FORMAT_SIZE:
        width = FORMAT_SIZE[fmt]
        raw = data[pos:pos + width]
        if len(raw) != width:
            raise ValueError("truncated encoded pointer")
        signed = fmt in (0x0A, 0x0B, 0x0C)
        value = int.from_bytes(raw, "little", signed=signed)
        pos += width
    else:
        raise ValueError("unsupported pointer format 0x%02x" % encoding)
    if app == 0x00:
        return value, pos
    if app == 0x10:
        return field_va + value, pos
    raise ValueError("unsupported pointer application 0x%02x" % encoding)


def read_range(data, pos, encoding):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    fmt = encoding & 0x0F
    if fmt == 0x01:
        return uleb(data, pos)
    if fmt == 0x09:
        return sleb(data, pos)
    if fmt in FORMAT_SIZE:
        width = FORMAT_SIZE[fmt]
        raw = data[pos:pos + width]
        if len(raw) != width:
            raise ValueError("truncated FDE range")
        return int.from_bytes(raw, "little"), pos + width
    raise ValueError("unsupported range format 0x%02x" % encoding)


def elf_sections(data):
    _exact_image_data(data, "data")
    if data[:4] != b"\x7fELF":
        raise ValueError("target is not an ELF image")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("target is not ELF64 little-endian")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if shnum == 0 or shstrndx >= shnum:
        raise ValueError("unsupported section table shape")
    raw = []
    for index in range(shnum):
        base = shoff + index * shentsize
        fields = struct.unpack_from("<IIQQQQ", data, base)
        raw.append({"name_off": fields[0], "type": fields[1],
                    "addr": fields[3], "offset": fields[4], "size": fields[5]})
    strings = raw[shstrndx]
    table = data[strings["offset"]:strings["offset"] + strings["size"]]
    for section in raw:
        zero = table.index(b"\x00", section["name_off"])
        section["name"] = table[section["name_off"]:zero].decode("ascii")
    return raw


def section_named(sections, name):
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_str(name, "name")
    for section in sections:
        if section["name"] == name:
            return section
    raise ValueError("required section %s is missing" % name)


def section_for_va(sections, va):
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for section in sections:
        if section["addr"] and section["addr"] <= va < section["addr"] + section["size"]:
            return section
    raise ValueError("no section maps VA 0x%x" % va)


def va_to_offset(sections, va):
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    section = section_for_va(sections, va)
    return section, section["offset"] + (va - section["addr"])


def parse_cie(data, id_pos, record_end, eh_off, eh_addr):
    _exact_image_data(data, "data")
    _exact_int(id_pos, "id_pos", 1 << 512, -(1 << 512))
    _exact_int(record_end, "record_end", 1 << 512, -(1 << 512))
    _exact_int(eh_off, "eh_off", 1 << 512, -(1 << 512))
    _exact_int(eh_addr, "eh_addr", 1 << 512, -(1 << 512))
    pos = id_pos + 4
    version = data[pos]
    pos += 1
    zero = data.index(b"\x00", pos)
    augmentation = data[pos:zero].decode("ascii")
    pos = zero + 1
    code_align, pos = uleb(data, pos)
    data_align, pos = sleb(data, pos)
    if version == 1:
        return_reg = data[pos]
        pos += 1
    else:
        return_reg, pos = uleb(data, pos)
    fde_encoding = 0x00
    personality = None
    if augmentation.startswith("z"):
        aug_len, pos = uleb(data, pos)
        aug_end = pos + aug_len
        if aug_end > record_end:
            raise ValueError("CIE augmentation overruns its record")
        for marker in augmentation[1:]:
            if marker == "R":
                fde_encoding = data[pos]
                pos += 1
            elif marker == "P":
                encoding = data[pos]
                pos += 1
                personality, pos = read_encoded(data, pos, encoding,
                                                eh_addr + (pos - eh_off))
            elif marker == "L":
                pos += 1
            elif marker == "S":
                continue
            else:
                raise ValueError("unsupported CIE augmentation %r" % marker)
        if pos > aug_end:
            raise ValueError("CIE augmentation shorter than its fields")
        pos = aug_end
    return {"version": version, "augmentation": augmentation,
            "code_align": code_align, "data_align": data_align,
            "return_reg": return_reg, "fde_encoding": fde_encoding,
            "personality": personality}


def parse_eh_frame(data, eh_off, eh_addr, eh_size):
    _exact_image_data(data, "data")
    _exact_int(eh_off, "eh_off", 1 << 512, -(1 << 512))
    _exact_int(eh_addr, "eh_addr", 1 << 512, -(1 << 512))
    _exact_int(eh_size, "eh_size", 1 << 512, -(1 << 512))
    records = []
    pos = eh_off
    end = eh_off + eh_size
    while pos + 4 <= end:
        length32, = struct.unpack_from("<I", data, pos)
        if length32 == 0:
            break
        if length32 == 0xFFFFFFFF:
            length, = struct.unpack_from("<Q", data, pos + 4)
            header = 12
        else:
            length = length32
            header = 4
        id_pos = pos + header
        record_end = id_pos + length
        if record_end > end:
            raise ValueError("truncated .eh_frame record at 0x%x" % pos)
        ident, = struct.unpack_from("<I", data, id_pos)
        records.append((pos, id_pos, ident, record_end))
        pos = record_end
    cies = {}
    for start, id_pos, ident, record_end in records:
        if ident == 0:
            cies[start] = parse_cie(data, id_pos, record_end, eh_off, eh_addr)
    fdes = []
    for _start, id_pos, ident, record_end in records:
        if ident == 0:
            continue
        cie_pos = id_pos - ident
        if cie_pos not in cies:
            raise ValueError("FDE at 0x%x names an unparsed CIE 0x%x" % (id_pos, cie_pos))
        cie = cies[cie_pos]
        pos = id_pos + 4
        field_va = eh_addr + (pos - eh_off)
        start, pos = read_encoded(data, pos, cie["fde_encoding"], field_va)
        length, pos = read_range(data, pos, cie["fde_encoding"])
        if pos > record_end:
            raise ValueError("FDE at 0x%x overruns its record" % id_pos)
        fdes.append({"start": start, "end": start + length, "cie": cie_pos})
    fdes.sort(key=lambda item: item["start"])
    return cies, fdes


def window_fdes(fdes, lo, hi):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    return [item for item in fdes if lo <= item["start"] and item["end"] <= hi]


def smallest_fde(fdes):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    if not fdes:
        raise ValueError("no FDE in the selected window")
    return min(fdes, key=lambda item: (item["end"] - item["start"], item["start"]))


def read_target(root):
    _exact_path_or_text(root, "root")
    path = os.path.join(root, TARGET_REL)
    with open(path, "rb") as handle:
        data = handle.read()
    digest = blob_sha256(data)
    if digest != TARGET_SHA256:
        raise AssertionError("target digest mismatch: " + digest)
    return data


def derive(root):
    _exact_path_or_text(root, "root")
    _exact_tables()
    data = read_target(root)
    sections = elf_sections(data)
    eh = section_named(sections, ".eh_frame")
    text = section_named(sections, ".text")
    cies, fdes = parse_eh_frame(data, eh["offset"], eh["addr"], eh["size"])
    inside = window_fdes(fdes, WINDOW_LO, WINDOW_HI)
    leaves = [item for item in inside if item["end"] - item["start"] <= LEAF_LIMIT]
    chosen = smallest_fde(inside)
    _, body_off = va_to_offset(sections, chosen["start"])
    body = data[body_off:body_off + chosen["end"] - chosen["start"]]
    entries = []
    for item in inside:
        _, offset = va_to_offset(sections, item["start"])
        size = item["end"] - item["start"]
        entries.append({"start": "0x%x" % item["start"],
                        "end": "0x%x" % item["end"],
                        "bytes": size,
                        "sha256": blob_sha256(data[offset:offset + size])})
    return {
        "target_sha256": blob_sha256(data),
        "target_bytes": len(data),
        "eh_frame": {"addr": "0x%x" % eh["addr"], "size": eh["size"]},
        "text": {"addr": "0x%x" % text["addr"], "size": text["size"]},
        "cie_count": len(cies),
        "fde_total": len(fdes),
        "cie_augmentations": sorted({cie["augmentation"] for cie in cies.values()}),
        "fde_encodings": ["0x%02x" % value
                          for value in sorted({cie["fde_encoding"]
                                               for cie in cies.values()})],
        "window": {"start": "0x%x" % WINDOW_LO, "end": "0x%x" % WINDOW_HI,
                   "fde_count": len(inside), "leaf_limit_bytes": LEAF_LIMIT,
                   "leaf_count": len(leaves)},
        "smallest": {"start": "0x%x" % chosen["start"],
                     "end": "0x%x" % chosen["end"],
                     "bytes": chosen["end"] - chosen["start"],
                     "sha256": blob_sha256(body),
                     "at_or_below_leaf_limit": bool(leaves)},
        "window_fdes": entries,
    }


def verify_objdump(text, data, sections):
    _exact_str(text, "text")
    _exact_image_data(data, "data")
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    checked = 0
    for line in text.splitlines():
        match = ADDR_LINE.match(line)
        if match is None:
            continue
        va = int(match.group(1), 16)
        raw = bytes.fromhex(match.group(2))
        _, offset = va_to_offset(sections, va)
        if data[offset:offset + len(raw)] != raw:
            raise AssertionError("window.txt bytes disagree at 0x%x" % va)
        checked += 1
    if checked == 0:
        raise ValueError("window.txt carries no instruction bytes")
    return checked


def verify_packet(root):
    _exact_path_or_text(root, "root")
    _exact_tables()
    derived = derive(root)
    packet = os.path.join(root, PACKET_REL)
    with open(os.path.join(packet, "evidence.json"), "r", encoding="utf-8") as handle:
        evidence = json.load(handle)
    recorded = evidence.get("derived")
    if recorded != derived:
        for key in sorted(set(derived) | set(recorded or {})):
            if (recorded or {}).get(key) != derived.get(key):
                print("mismatch field: %s" % key)
        raise AssertionError("evidence.json derived block disagrees with target bytes")
    expected_frames = []
    for entry in derived["window_fdes"]:
        expected_frames.append("0x%x..0x%x bytes=%d sha256=%s"
                               % (int(entry["start"], 16),
                                  int(entry["end"], 16),
                                  entry["bytes"], entry["sha256"]))
    frames_path = os.path.join(packet, "frames.txt")
    if not os.path.isfile(frames_path):
        raise AssertionError("frames.txt is missing from the packet")
    with open(frames_path, "r", encoding="utf-8") as handle:
        saved_frames = handle.read().splitlines()
    if saved_frames != expected_frames:
        shown = False
        for index in range(min(len(saved_frames), len(expected_frames))):
            if saved_frames[index] != expected_frames[index]:
                print("frames.txt first mismatch at line %d" % (index + 1))
                print("recorded: " + saved_frames[index])
                print("derived:  " + expected_frames[index])
                shown = True
                break
        if not shown:
            print("frames.txt lines recorded=%d derived=%d"
                  % (len(saved_frames), len(expected_frames)))
        raise AssertionError("frames.txt disagrees with the re-derived FDE lines")
    print("frames_txt_lines=%d" % len(expected_frames))
    checked = 0
    window_path = os.path.join(packet, "window.txt")
    if os.path.isfile(window_path):
        data = read_target(root)
        with open(window_path, "r", encoding="utf-8") as handle:
            checked = verify_objdump(handle.read(), data, elf_sections(data))
    return derived, checked


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description="node #115 .eh_frame window census checker")
    parser.add_argument("--root", default=".")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args(argv)
    if args.emit:
        print(json.dumps(derive(args.root), indent=2, sort_keys=True))
        return 0
    derived, checked = verify_packet(args.root)
    print("target_sha256=" + derived["target_sha256"])
    print("fde_total=%d" % derived["fde_total"])
    print("window_fde_count=%d" % derived["window"]["fde_count"])
    print("leaf_count=%d" % derived["window"]["leaf_count"])
    print("smallest=%s..%s bytes=%d" % (derived["smallest"]["start"],
                                         derived["smallest"]["end"],
                                         derived["smallest"]["bytes"]))
    print("window_txt_lines=%d" % checked)
    print("checker: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
