#!/usr/bin/env python3
"""Derive the node #115 dynamic symbol-version requirements from pinned bytes.

Static analysis only. The pinned capture in artifacts/node/115/hl-node is read
in place and never executed, copied or written. Every value printed or compared
here is computed from those bytes. The committed packet under
research/work-items/RE-002-node115-libstdcxx-abi/ records the same values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

TARGET_RELATIVE = os.path.join("artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

SECTION_NAMES = (".dynsym", ".dynstr", ".dynamic", ".gnu.version", ".gnu.version_r", ".text")
SHT_NOBITS = 8
SH_SIZE_OFFSET = 32
DT_NULL = 0
DT_NEEDED = 1
DT_VERSYM = 0x6FFFFFF0
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF
SHDR = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")
VERNEED = struct.Struct("<HHIII")
VERNAUX = struct.Struct("<IHHII")


class DerivationError(AssertionError):
    """Raised when the pinned bytes violate an invariant recorded by the packet."""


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
    _exact_int(DT_NEEDED, "dt needed", 1 << 512, -(1 << 512))
    _exact_int(DT_NULL, "dt null", 1 << 512, -(1 << 512))
    _exact_int(DT_VERNEED, "dt verneed", 1 << 512, -(1 << 512))
    _exact_int(DT_VERNEEDNUM, "dt verneednum", 1 << 512, -(1 << 512))
    _exact_int(DT_VERSYM, "dt versym", 1 << 512, -(1 << 512))
    _exact_tuple(SECTION_NAMES, "section names")
    _exact_pinned(SECTION_NAMES, "section names")
    _exact_int(SHT_NOBITS, "sht nobits", 1 << 512, -(1 << 512))
    _exact_int(SH_SIZE_OFFSET, "sh size offset", 1 << 512, -(1 << 512))
    _exact_str(TARGET_RELATIVE, "target relative")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def need(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise DerivationError(message)


def read_elf_sections(data):
    _exact_image_data(data, "data")
    need(len(data) >= 64, "file is shorter than the ELF header")
    need(data[:4] == b"\x7fELF", "missing ELF magic")
    need(data[4] == 2, "not an ELFCLASS64 file")
    need(data[5] == 1, "not an ELFDATA2LSB file")
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    (shentsize,) = struct.unpack_from("<H", data, 0x3A)
    (shnum,) = struct.unpack_from("<H", data, 0x3C)
    (shstrndx,) = struct.unpack_from("<H", data, 0x3E)
    need(shentsize == SHDR.size, "unexpected section header size %d" % shentsize)
    need(shnum >= 1, "no section header table")
    need(shstrndx < shnum, "section name table index %d is out of range" % shstrndx)
    need(shoff + shnum * shentsize <= len(data), "section header table is outside the file")
    headers = []
    for index in range(shnum):
        header_offset = shoff + index * shentsize
        headers.append((header_offset, SHDR.unpack_from(data, header_offset)))
    name_header = headers[shstrndx][1]
    need(name_header[4] + name_header[5] <= len(data), "section name table is outside the file")
    name_blob = data[name_header[4]:name_header[4] + name_header[5]]
    sections = {}
    for header_offset, values in headers:
        end = name_blob.find(b"\x00", values[0])
        need(end >= 0, "unterminated section name")
        label = name_blob[values[0]:end].decode("utf-8")
        entry = {
            "header_offset": header_offset,
            "type": values[1],
            "addr": values[3],
            "offset": values[4],
            "size": values[5],
            "entsize": values[9],
        }
        if entry["type"] != SHT_NOBITS:
            need(entry["offset"] + entry["size"] <= len(data), "section %r is outside the file" % label)
        else:
            need(entry["offset"] <= len(data), "section %r starts outside the file" % label)
        sections.setdefault(label, []).append(entry)
    return sections


def single_section(sections, name):
    _exact_dict(sections, "sections")
    _exact_str(name, "name")
    found = sections.get(name, [])
    need(len(found) == 1, "expected exactly one %s section, found %d" % (name, len(found)))
    return found[0]


def read_dynamic(data, sections):
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    section = single_section(sections, ".dynamic")
    need(section["entsize"] in (0, 16), "unexpected .dynamic entry size %d" % section["entsize"])
    need(section["size"] % 16 == 0, ".dynamic size is not a multiple of 16")
    needed = []
    values = {}
    offsets = {}
    terminated = False
    for index in range(section["size"] // 16):
        entry_offset = section["offset"] + index * 16
        need(entry_offset + 16 <= len(data), ".dynamic entry is outside the file")
        tag, value = struct.unpack_from("<qQ", data, entry_offset)
        if tag == DT_NULL:
            terminated = True
            break
        if tag == DT_NEEDED:
            needed.append((entry_offset, value))
            continue
        need(tag not in values, "duplicate .dynamic tag 0x%x" % tag)
        values[tag] = value
        offsets[tag] = entry_offset
    need(terminated, ".dynamic table is not DT_NULL-terminated")
    need(needed, ".dynamic has no DT_NEEDED entry")
    return {"needed": needed, "values": values, "offsets": offsets}


def read_version_need(data, sections, dynamic, dynstr):
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(dynamic, "dynamic")
    _exact_dict(dynstr, "dynstr")
    section = single_section(sections, ".gnu.version_r")
    values = dynamic["values"]
    need(DT_VERNEED in values, ".dynamic has no DT_VERNEED")
    need(DT_VERNEEDNUM in values, ".dynamic has no DT_VERNEEDNUM")
    addr = values[DT_VERNEED]
    count = values[DT_VERNEEDNUM]
    need(count >= 1, "DT_VERNEEDNUM is zero")
    need(section["addr"] <= addr < section["addr"] + section["size"], "DT_VERNEED points outside .gnu.version_r")
    cursor = section["offset"] + (addr - section["addr"])
    limit = section["offset"] + section["size"]
    records = []
    indices = {}
    for position in range(count):
        need(cursor + VERNEED.size <= limit, "version-need record %d is outside .gnu.version_r" % position)
        revision, entry_count, file_offset, aux_offset, next_offset = VERNEED.unpack_from(data, cursor)
        need(entry_count >= 1, "version-need record %d has no entries" % position)
        file_name = dynstr(file_offset)
        need(next_offset != 0 or position == count - 1, "version-need chain ends before record %d" % count)
        need(aux_offset >= VERNEED.size, "version-need aux offset points inside its own header")
        aux = cursor + aux_offset
        entries = []
        for entry in range(entry_count):
            need(aux + VERNAUX.size <= limit, "version-need aux record is outside .gnu.version_r")
            _entry_hash, _flags, other, entry_name_offset, entry_next = VERNAUX.unpack_from(data, aux)
            index = other & 0x7FFF
            need(index >= 2, "version-need index %d is reserved" % index)
            need(index not in indices, "duplicate version-need index %d" % index)
            name = dynstr(entry_name_offset)
            need(name != "", "empty version-need name at index %d" % index)
            indices[index] = (file_name, name)
            entries.append({"index": index, "name": name})
            if entry + 1 < entry_count:
                need(entry_next >= VERNAUX.size, "version-need aux chain does not advance")
                aux += entry_next
        records.append({"file": file_name, "revision": revision, "entries": entries})
        if position + 1 < count:
            need(next_offset >= VERNEED.size, "version-need chain does not advance")
            cursor += next_offset
    return {"addr": "0x%x" % addr, "count": count, "records": records, "indices": indices}


def read_symbols(data, sections, dynamic, indices):
    _exact_image_data(data, "data")
    _exact_dict(sections, "sections")
    _exact_dict(dynamic, "dynamic")
    if type(indices) not in (list, tuple):
        raise ValueError("indices must be an exact list or tuple")
    version = single_section(sections, ".gnu.version")
    symbols = single_section(sections, ".dynsym")
    values = dynamic["values"]
    need(DT_VERSYM in values, ".dynamic has no DT_VERSYM")
    need(values[DT_VERSYM] == version["addr"],
         "DT_VERSYM 0x%x does not match .gnu.version 0x%x" % (values[DT_VERSYM], version["addr"]))
    need(version["size"] % 2 == 0, ".gnu.version size is odd")
    need(symbols["size"] % SYM.size == 0, ".dynsym size is not a multiple of %d" % SYM.size)
    count = version["size"] // 2
    symbol_count = symbols["size"] // SYM.size
    need(count == symbol_count,
         "version index count %d does not match %d dynamic symbols" % (count, symbol_count))
    table = struct.unpack_from("<%dH" % count, data, version["offset"])
    carriers = 0
    defined = 0
    for index in range(symbol_count):
        raw = table[index]
        need((raw & 0x8000) == 0, "hidden version index at dynamic symbol %d" % index)
        if raw < 2:
            continue
        need(raw in indices, "version index %d has no version-need record" % raw)
        carriers += 1
        _name_offset, _info, _other, section_index, _value, size = SYM.unpack_from(
            data, symbols["offset"] + index * SYM.size)
        if section_index != 0 and size > 0:
            defined += 1
    return {
        "symbols": symbol_count,
        "version_indices": count,
        "version_carriers": carriers,
        "defined_nonempty_versioned": defined,
    }


def derive(data):
    _exact_image_data(data, "data")
    _exact_tables()
    sections = read_elf_sections(data)
    geometry = {}
    for name in SECTION_NAMES:
        section = single_section(sections, name)
        geometry[name] = {
            "addr": "0x%x" % section["addr"],
            "offset": "0x%x" % section["offset"],
            "size": "0x%x" % section["size"],
        }
    dynstr_section = single_section(sections, ".dynstr")
    need(dynstr_section["size"] > 0, ".dynstr is empty")
    dynstr_blob = data[dynstr_section["offset"]:dynstr_section["offset"] + dynstr_section["size"]]
    need(dynstr_blob.endswith(b"\x00"), ".dynstr does not end with a NUL byte")

    def dynstr(offset):
        need(0 <= offset < len(dynstr_blob), "string offset 0x%x is outside .dynstr" % offset)
        end = dynstr_blob.find(b"\x00", offset)
        need(end >= 0, "unterminated .dynstr string at 0x%x" % offset)
        return dynstr_blob[offset:end].decode("utf-8")

    dynamic = read_dynamic(data, sections)
    needed = [dynstr(value) for _offset, value in dynamic["needed"]]
    version_need = read_version_need(data, sections, dynamic, dynstr)
    symbols = read_symbols(data, sections, dynamic, version_need["indices"])
    return {
        "sections": geometry,
        "needed": needed,
        "version_need": {
            "addr": version_need["addr"],
            "num": version_need["count"],
            "records": version_need["records"],
            "indices": len(version_need["indices"]),
        },
        "dynsym": symbols,
    }


def corruption_controls(data):
    _exact_image_data(data, "data")
    base = derive(data)
    sections = read_elf_sections(data)
    dynamic = read_dynamic(data, sections)
    dynstr_section = single_section(sections, ".dynstr")
    version_need_section = single_section(sections, ".gnu.version_r")
    start = version_need_section["offset"] + (dynamic["values"][DT_VERNEED] - version_need_section["addr"])
    _revision, _entries, file_offset, aux_offset, _next = VERNEED.unpack_from(data, start)
    aux = start + aux_offset
    _hash, _flags, _other, name_offset, _entry_next = VERNAUX.unpack_from(data, aux)
    first_file_byte = dynstr_section["offset"] + file_offset
    first_name_byte = dynstr_section["offset"] + name_offset
    need(data[first_name_byte:first_name_byte + 8] == b"GLIBCXX_",
         "first version-need name is not GLIBCXX_*")
    version_header = single_section(sections, ".gnu.version")["header_offset"]
    dynsym_header = single_section(sections, ".dynsym")["header_offset"]

    def mutate(offset, replacement):
        copy = bytearray(data)
        copy[offset:offset + len(replacement)] = replacement
        return bytes(copy)

    controls = []

    def expect_rejected(label, blob):
        try:
            derive(blob)
        except DerivationError as error:
            controls.append({"control": label, "outcome": "rejected", "detail": str(error)})
            return
        raise DerivationError("corruption control %r was accepted" % label)

    def expect_changed(label, blob, field):
        mutated = derive(blob)
        if mutated[field] == base[field]:
            raise DerivationError("corruption control %r did not change %s" % (label, field))
        controls.append({"control": label, "outcome": "changed", "detail": field})

    expect_rejected("truncated file", data[:len(data) // 2])
    expect_rejected("broken ELF magic", mutate(1, b"X"))
    expect_rejected("zero DT_VERNEED", mutate(dynamic["offsets"][DT_VERNEED], struct.pack("<Q", 0)))
    expect_rejected("zero DT_VERNEEDNUM", mutate(dynamic["offsets"][DT_VERNEEDNUM], struct.pack("<Q", 0)))
    expect_rejected(
        "short .gnu.version",
        mutate(version_header + SH_SIZE_OFFSET,
               struct.pack("<Q", single_section(sections, ".gnu.version")["size"] - 2)),
    )
    expect_rejected(
        "short .dynsym",
        mutate(dynsym_header + SH_SIZE_OFFSET,
               struct.pack("<Q", single_section(sections, ".dynsym")["size"] - SYM.size)),
    )
    expect_changed("altered needed-file name", mutate(first_file_byte, b"X"), "needed")
    expect_changed("altered version name", mutate(first_name_byte, b"X"), "version_need")
    return controls


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def target_path(root=None):
    if root is not None:
        _exact_path_or_text(root, "root")
    return os.path.join(root or repo_root(), TARGET_RELATIVE)


def read_bytes(path):
    _exact_path_or_text(path, "path")
    with open(path, "rb") as handle:
        return handle.read()


def authenticate(data):
    _exact_image_data(data, "data")
    need(len(data) == TARGET_SIZE, "target size %d does not match %d" % (len(data), TARGET_SIZE))
    digest = hashlib.sha256(data).hexdigest()
    need(digest == TARGET_SHA256, "target sha256 %s does not match %s" % (digest, TARGET_SHA256))
    return digest


def summary(path=None):
    if path is not None:
        _exact_path_or_text(path, "path")
    _exact_tables()
    data = read_bytes(path or target_path())
    digest = authenticate(data)
    result = {"target": {"sha256": digest, "size": len(data)}}
    result.update(derive(data))
    return result


def compare_packet(packet, derived):
    _exact_path_or_text(packet, "packet")
    _exact_dict(derived, "derived")
    evidence_path = os.path.join(packet, "evidence.json")
    need(os.path.isfile(evidence_path), "missing %s" % evidence_path)
    with open(evidence_path, "r", encoding="utf-8") as handle:
        evidence = json.load(handle)
    recorded = evidence.get("derived")
    need(isinstance(recorded, dict), "evidence.json has no derived object")
    for key in sorted(set(recorded) | set(derived)):
        if recorded.get(key) != derived.get(key):
            raise DerivationError("packet value %r differs from the pinned bytes" % (key,))
    return True


def print_summary(derived):
    _exact_dict(derived, "derived")
    print("target size %d" % derived["target"]["size"])
    print("target sha256 %s" % derived["target"]["sha256"])
    for name in SECTION_NAMES:
        entry = derived["sections"][name]
        print("section %-15s addr %s offset %s size %s" % (name, entry["addr"], entry["offset"], entry["size"]))
    for name in derived["needed"]:
        print("DT_NEEDED %s" % name)
    version = derived["version_need"]
    print("DT_VERNEED %s DT_VERNEEDNUM %d" % (version["addr"], version["num"]))
    for record in version["records"]:
        print("verneed file %s revision %d entries %d" %
              (record["file"], record["revision"], len(record["entries"])))
        for entry in record["entries"]:
            print("  index %d %s" % (entry["index"], entry["name"]))
    symbols = derived["dynsym"]
    print("dynsym symbols %d version indices %d" % (symbols["symbols"], symbols["version_indices"]))
    print("symbols carrying a version-need index %d" % symbols["version_carriers"])
    print("defined non-empty versioned symbols %d" % symbols["defined_nonempty_versioned"])


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description="Derive node #115 dynamic symbol-version requirements.")
    parser.add_argument("--target", default=None, help="path to the pinned hl-node capture")
    parser.add_argument("--packet", default=None, help="packet directory holding evidence.json")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--skip-controls", action="store_true")
    args = parser.parse_args(argv)
    data = read_bytes(args.target or target_path())
    digest = authenticate(data)
    derived = derive(data)
    if not args.skip_controls:
        corruption_controls(data)
    result = {"target": {"sha256": digest, "size": len(data)}}
    result.update(derived)
    if args.format == "text":
        print_summary(result)
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    if args.packet:
        compare_packet(args.packet, result)
        print("packet matches the pinned bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
