#!/usr/bin/env python3
"""Checker for RE-001-node115-ehframe-hdr-index.

Reads artifacts/node/115/hl-node in place (read-only; never copied, never
executed) and re-derives every value recorded in the packet:

- the .eh_frame_hdr and .eh_frame section geometry (VA, file offset, size);
- the four .eh_frame_hdr header bytes (version, eh_frame_ptr encoding,
  fde_count encoding, binary-search table encoding);
- the resolved eh_frame pointer, the FDE count, and the table address and
  first-slice table bytes;
- the FDE start/size comparison for the first eight index entries.

Each derived value is compared with the packet record
research/work-items/RE-001-node115-ehframe-hdr-index/evidence.json and with
the recorded excerpts header.txt and index.txt. A corrupted copy of the
derived record must be rejected by the same comparison.
"""
import hashlib
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-ehframe-hdr-index")
PACKET_FILES = ("evidence.json", "header.txt", "index.txt")
SLICE = 8
SECTIONS = ("target", "eh_frame_hdr", "eh_frame", "index", "ends_from_fde")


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
    _exact_str(PACKET, "packet")
    _exact_tuple(PACKET_FILES, "packet files")
    _exact_pinned(PACKET_FILES, "packet files")
    _exact_str(ROOT, "root")
    _exact_tuple(SECTIONS, "sections")
    _exact_pinned(SECTIONS, "sections")
    _exact_int(SLICE, "slice", 1 << 512, -(1 << 512))
    _exact_str(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")

def u16(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<Q", buf, off)[0]


def i16(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<h", buf, off)[0]


def i32(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<i", buf, off)[0]


def i64(buf, off):
    _exact_image_data(buf, "buf")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return struct.unpack_from("<q", buf, off)[0]


def uleb(buf, pos):
    _exact_image_data(buf, "buf")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7


def sleb(buf, pos):
    _exact_image_data(buf, "buf")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            if byte & 0x40:
                value -= 1 << shift
            return value, pos


def encoded(buf, pos, enc, field_va, section_va):
    _exact_image_data(buf, "buf")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(enc, "enc", 1 << 512, -(1 << 512))
    _exact_int(field_va, "field_va", 1 << 512, -(1 << 512))
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    fmt = enc & 0x0F
    base = enc & 0x70
    if fmt == 0x00:
        value = u64(buf, pos)
        pos += 8
    elif fmt == 0x01:
        value, pos = uleb(buf, pos)
    elif fmt == 0x02:
        value = u16(buf, pos)
        pos += 2
    elif fmt == 0x03:
        value = u32(buf, pos)
        pos += 4
    elif fmt == 0x04:
        value = u64(buf, pos)
        pos += 8
    elif fmt == 0x09:
        value, pos = sleb(buf, pos)
    elif fmt == 0x0A:
        value = i16(buf, pos)
        pos += 2
    elif fmt == 0x0B:
        value = i32(buf, pos)
        pos += 4
    elif fmt == 0x0C:
        value = i64(buf, pos)
        pos += 8
    else:
        raise AssertionError("unsupported DW_EH_PE format in 0x%02x" % enc)
    if base == 0x00:
        return value, pos
    if base == 0x10:
        return value + field_va, pos
    if base == 0x30:
        return value + section_va, pos
    raise AssertionError("unsupported DW_EH_PE application in 0x%02x" % enc)


def read_sections(data):
    _exact_image_data(data, "data")
    assert data[:4] == b"\x7fELF", "not an ELF file"
    assert data[4] == 2, "not ELFCLASS64"
    assert data[5] == 1, "not little-endian"
    shoff = u64(data, 0x28)
    shentsize = u16(data, 0x3A)
    shnum = u16(data, 0x3C)
    shstrndx = u16(data, 0x3E)
    assert shentsize == 64, "unexpected section header size %d" % shentsize
    assert shnum > 0, "empty section header table"
    sections = []
    for index in range(shnum):
        off = shoff + index * shentsize
        sections.append({
            "index": index,
            "name_off": u32(data, off),
            "addr": u64(data, off + 16),
            "offset": u64(data, off + 24),
            "size": u64(data, off + 32),
        })
    strtab = sections[shstrndx]
    names = data[strtab["offset"]:strtab["offset"] + strtab["size"]]
    for item in sections:
        end = names.index(b"\x00", item["name_off"])
        item["name"] = names[item["name_off"]:end].decode("ascii")
    return sections


def find_section(sections, name):
    if type(sections) not in (list, tuple):
        raise ValueError("sections must be an exact list or tuple")
    _exact_str(name, "name")
    for item in sections:
        if item["name"] == name:
            return item
    raise AssertionError("section %s is missing" % name)


def parse_cie(buf, pos, section_va):
    _exact_image_data(buf, "buf")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    version = buf[pos]
    pos += 1
    end = buf.index(b"\x00", pos)
    augmentation = buf[pos:end].decode("latin-1")
    pos = end + 1
    _, pos = uleb(buf, pos)
    _, pos = sleb(buf, pos)
    if version == 1:
        pos += 1
    else:
        _, pos = uleb(buf, pos)
    fde_enc = 0x00
    if augmentation.startswith("z"):
        aug_len, pos = uleb(buf, pos)
        stop = pos + aug_len
        cursor = pos
        for char in augmentation[1:]:
            if cursor >= stop:
                break
            if char == "R":
                fde_enc = buf[cursor]
                cursor += 1
            elif char == "P":
                pointer_enc = buf[cursor]
                cursor += 1
                _, cursor = encoded(buf, cursor, pointer_enc, section_va + cursor, section_va)
            elif char == "L":
                cursor += 1
            elif char == "S":
                pass
            else:
                break
        pos = stop
    return {"version": version, "augmentation": augmentation, "fde_enc": fde_enc}


def parse_eh_frame(buf, section_va):
    _exact_image_data(buf, "buf")
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    cies = {}
    fdes = []
    pos = 0
    total = len(buf)
    while pos + 4 <= total:
        length = u32(buf, pos)
        body = pos + 4
        if length == 0:
            pos = body
            continue
        if length == 0xFFFFFFFF:
            length = u64(buf, pos + 4)
            body = pos + 12
        end = body + length
        assert end <= total, "record overruns .eh_frame at offset 0x%x" % pos
        cie_pointer = u32(buf, body)
        if cie_pointer == 0:
            cies[section_va + pos] = parse_cie(buf, body + 4, section_va)
        else:
            cie_va = section_va + body - cie_pointer
            cie = cies.get(cie_va)
            assert cie is not None, "FDE at 0x%x references unknown CIE 0x%x" % (section_va + pos, cie_va)
            cursor = body + 4
            start, cursor = encoded(buf, cursor, cie["fde_enc"], section_va + cursor, section_va)
            size, cursor = encoded(buf, cursor, cie["fde_enc"] & 0x0F, section_va + cursor, section_va)
            fdes.append({"record_va": section_va + pos, "start": start, "size": size})
        pos = end
    return fdes


def derive_records(data):
    _exact_image_data(data, "data")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == TARGET_SHA256, "pinned target digest mismatch: %s" % digest
    sections = read_sections(data)
    header = find_section(sections, ".eh_frame_hdr")
    ehframe = find_section(sections, ".eh_frame")
    assert header["size"] >= 12, ".eh_frame_hdr is shorter than its 12-byte header"
    header_buf = data[header["offset"]:header["offset"] + header["size"]]
    ehframe_buf = data[ehframe["offset"]:ehframe["offset"] + ehframe["size"]]
    version = header_buf[0]
    pointer_enc = header_buf[1]
    count_enc = header_buf[2]
    table_enc = header_buf[3]
    cursor = 4
    pointer, cursor = encoded(header_buf, cursor, pointer_enc, header["addr"] + 4, header["addr"])
    count, cursor = encoded(header_buf, cursor, count_enc, header["addr"] + cursor, header["addr"])
    table_offset = cursor
    entries = []
    offsets = []
    for _ in range(count):
        offsets.append(cursor)
        start, cursor = encoded(header_buf, cursor, table_enc, header["addr"] + cursor, header["addr"])
        fde, cursor = encoded(header_buf, cursor, table_enc, header["addr"] + cursor, header["addr"])
        entries.append({"start": start, "fde": fde})
    starts = [item["start"] for item in entries]
    fdes = parse_eh_frame(ehframe_buf, ehframe["addr"])
    nonzero = sorted(item["start"] for item in fdes if item["start"] != 0)
    slice_entries = entries[:SLICE]
    slice_end = offsets[SLICE] if len(offsets) > SLICE else cursor
    slice_bytes = header_buf[table_offset:slice_end]
    by_record = dict((item["record_va"], item) for item in fdes)
    checked = 0
    positive = 0
    start_mismatches = 0
    end_differs = 0
    for index, entry in enumerate(slice_entries):
        record = by_record.get(entry["fde"])
        if record is None:
            continue
        checked += 1
        if record["start"] != entry["start"]:
            start_mismatches += 1
        if record["size"] > 0:
            positive += 1
        if index + 1 < len(slice_entries):
            if record["start"] + record["size"] != slice_entries[index + 1]["start"]:
                end_differs += 1
    return {
        "target": {
            "release": "node115",
            "path": "artifacts/node/115/hl-node",
            "size": len(data),
            "sha256": digest,
        },
        "eh_frame_hdr": {
            "va": hex(header["addr"]),
            "file_offset": hex(header["offset"]),
            "size": header["size"],
            "version": version,
            "eh_frame_ptr_enc": "0x%02x" % pointer_enc,
            "fde_count_enc": "0x%02x" % count_enc,
            "table_enc": "0x%02x" % table_enc,
            "eh_frame_ptr": hex(pointer),
            "eh_frame_ptr_matches_section": pointer == ehframe["addr"],
            "fde_count": count,
            "table_va": hex(header["addr"] + table_offset),
            "header_hex": header_buf[:32].hex(),
            "header_sha256": hashlib.sha256(header_buf[:32]).hexdigest(),
        },
        "eh_frame": {
            "va": hex(ehframe["addr"]),
            "file_offset": hex(ehframe["offset"]),
            "size": ehframe["size"],
            "fde_records": len(fdes),
            "nonzero_start_records": len(nonzero),
        },
        "index": {
            "entries": count,
            "first_start": hex(starts[0]) if starts else None,
            "last_start": hex(starts[-1]) if starts else None,
            "monotonic_strict": all(starts[i] < starts[i + 1] for i in range(len(starts) - 1)),
            "duplicate_starts": len(starts) - len(set(starts)),
            "missing_fde_starts": len(set(nonzero) - set(starts)),
            "index_only_starts": len(set(starts) - set(nonzero)),
            "slice": [{"start": hex(item["start"]), "fde": hex(item["fde"])} for item in slice_entries],
            "slice_hex": slice_bytes.hex(),
            "slice_sha256": hashlib.sha256(slice_bytes).hexdigest(),
        },
        "ends_from_fde": {
            "records_checked": checked,
            "positive_ranges": positive,
            "start_mismatches": start_mismatches,
            "end_differs_from_next_index_start": end_differs,
        },
    }


def derive():
    _exact_tables()
    assert os.path.isfile(TARGET), "pinned target %s is missing" % TARGET
    with open(TARGET, "rb") as handle:
        data = handle.read()
    return derive_records(data)


def read_packet_text(name):
    _exact_str(name, "name")
    with open(os.path.join(PACKET, name), "rb") as handle:
        return handle.read().decode("utf-8")


def pick(node, keys):
    if type(node) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("node must be exact")
    if type(keys) not in (list, tuple):
        raise ValueError("keys must be an exact list or tuple")
    for key in keys:
        if not isinstance(node, dict) or key not in node:
            return None
        node = node[key]
    return node


def compare(derived, recorded):
    if type(derived) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("derived must be exact")
    if type(recorded) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("recorded must be exact")
    for section in SECTIONS:
        for key in sorted(derived[section]):
            path = [section, key]
            expected = derived[section][key]
            found = pick(recorded, path)
            assert found == expected, "%s mismatch: derived %r recorded %r" % (".".join(path), expected, found)


def check_excerpts(derived):
    _exact_dict(derived, "derived")
    header_text = read_packet_text("header.txt")
    expected_header = derived["eh_frame_hdr"]["header_hex"] + "\n"
    assert header_text == expected_header, "header.txt does not match the derived header bytes"
    index_text = read_packet_text("index.txt")
    expected_index = "".join("%s %s\n" % (item["start"], item["fde"]) for item in derived["index"]["slice"])
    assert index_text == expected_index, "index.txt does not match the derived index slice"


def corruption_control(derived, recorded):
    _exact_dict(derived, "derived")
    _exact_dict(recorded, "recorded")
    broken = json.loads(json.dumps(derived))
    broken["eh_frame_hdr"]["version"] = derived["eh_frame_hdr"]["version"] + 1
    try:
        compare(broken, recorded)
    except AssertionError:
        return
    raise AssertionError("corrupted derived header version was accepted")


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    argv = list(sys.argv[1:] if argv is None else argv)
    derived = derive()
    if "--derive-json" in argv:
        print(json.dumps(derived, indent=2, sort_keys=True))
        return 0
    assert os.path.isdir(PACKET), "packet directory %s is missing" % PACKET
    for name in PACKET_FILES:
        assert os.path.isfile(os.path.join(PACKET, name)), "packet file %s is missing" % name
    recorded = json.loads(read_packet_text("evidence.json"))
    compare(derived, recorded)
    check_excerpts(derived)
    corruption_control(derived, recorded)
    print("packet=%s OK" % os.path.basename(PACKET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
