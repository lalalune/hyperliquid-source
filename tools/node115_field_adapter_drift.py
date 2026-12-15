#!/usr/bin/env python3
"""RE-014: source-bound node115 field caller and strict adapter extent drift.

Static bytes and metadata only. No captured/native/compiler/evaluator execution.
The explicit official artifact is a compatibility provider, not an original-build claim.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

import elf_index
from build_provenance import program_headers

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
ARCHIVE_SHA256 = 'ca804049dc84fa29d47c1ceb7012c7688a6848b5c858bd598ba484a0652ab256'
ARCHIVE_SIZE = 2917630
MEMBER = 'core-e60dd2ab51fbc7de.core.61a85662de008515-cgu.0.rcgu.o'
MEMBER_SHA256 = '57ca580737b890eebfb33d5d66c6a24e3e6d6e8c7d71ac11695252d6f0032d13'
PARENT_START, PARENT_END = 0x167d950, 0x167dad6
ADAPTER_START, ADAPTER_END = 0x1686bd0, 0x1686e46
PARENT_SECTION = '.text._ZN4core3fmt8builders11DebugStruct5field17h1d514c80a2f1f809E'
ADAPTER_SECTION = '.text._ZN68_$LT$core..fmt..builders..PadAdapter$u20$as$u20$core..fmt..Write$GT$9write_str17h26b230683c3cc8feE'
FIELD_ROLES = {93: (2, 'literal', b', '), 100: (2, 'literal', b' { '),
               154: (2, 'literal', b': '), 207: (2, 'literal', b' {\n'),
               284: (2, 'vtable', None), 294: (9, 'adapter', None),
               309: (2, 'literal', b': '), 324: (9, 'adapter', None),
               370: (2, 'literal', b',\n')}


class EvidenceError(ValueError):
    pass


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



def _exact_tables():
    _exact_int(ADAPTER_END, "adapter end", 1 << 64, -(1 << 63))
    _exact_str(ADAPTER_SECTION, "adapter section")
    _exact_int(ADAPTER_START, "adapter start", 1 << 64, -(1 << 63))
    _exact_str(ARCHIVE_SHA256, "archive sha256")
    _exact_int(ARCHIVE_SIZE, "archive size", 1 << 64, -(1 << 63))
    _exact_dict(FIELD_ROLES, "field roles")
    _exact_pinned(FIELD_ROLES, "field roles")
    _exact_str(MEMBER, "member")
    _exact_str(MEMBER_SHA256, "member sha256")
    _exact_int(PARENT_END, "parent end", 1 << 64, -(1 << 63))
    _exact_str(PARENT_SECTION, "parent section")
    _exact_int(PARENT_START, "parent start", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 64, -(1 << 63))

def need(condition, message):
    _exact_condition(condition, message)
    if not condition:
        raise EvidenceError(message)


def sha(data):
    _exact_image_data(data)
    _exact_tables()
    return hashlib.sha256(data).hexdigest()


def authenticate_target(data):
    _exact_bytes(data, "data")
    _exact_tables()
    need(type(data) is bytes and len(data) == TARGET_SIZE and sha(data) == TARGET_SHA256,
         'expected immutable authenticated node115 size/SHA-256')


def authenticate_archive(data):
    _exact_bytes(data, "data")
    _exact_tables()
    need(type(data) is bytes and len(data) == ARCHIVE_SIZE and sha(data) == ARCHIVE_SHA256,
         'expected immutable authenticated official libcore archive size/SHA-256')


def archive_member(data):
    _exact_bytes(data, "data")
    _exact_tables()
    need(type(data) is bytes and data[:8] == b'!<arch>\n', 'expected GNU ar archive')
    cursor, names, found = 8, b'', []
    while cursor < len(data):
        header = data[cursor:cursor + 60]
        need(len(header) == 60 and header[58:60] == b'`\n', 'invalid ar member header')
        try:
            size = int(header[48:58]); name = header[:16].decode('ascii').rstrip()
        except (ValueError, UnicodeDecodeError) as error:
            raise EvidenceError('invalid ar name/size') from error
        offset = cursor + 60
        need(size >= 0 and offset + size <= len(data), 'truncated ar member')
        body = data[offset:offset + size]
        if name == '//':
            names = body
        elif name.startswith('/') and name[1:].isdigit():
            index = int(name[1:]); end = names.find(b'/\n', index)
            need(0 <= index < len(names) and end >= index, 'invalid ar long name')
            name = names[index:end].decode('ascii')
        else:
            name = name.rstrip('/')
        if name == MEMBER:
            found.append((body, offset))
        cursor = offset + size + size % 2
    need(cursor == len(data) and len(found) == 1, 'expected one exact core object member')
    return found[0]


class Image:
    """Existing main section/program readers, with bounded symbol/RELA access."""
    def __init__(self, data, kind):
        _exact_bytes(data, "data")
        _exact_int(kind, "kind", 1 << 128, -(1 << 128))
        _exact_tables()
        need(type(data) is bytes and len(data) >= 64, 'expected immutable ELF bytes')
        need(data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<H', data, 18)[0] == 62,
             'expected AMD64 ELF64 little-endian')
        need(struct.unpack_from('<H', data, 16)[0] == kind, 'unexpected ELF object type')
        self.data = data
        self.sections = elf_index.sections(data)
        self.programs = program_headers(data)
        self.shoff = struct.unpack_from('<Q', data, 40)[0]
        need(struct.unpack_from('<H', data, 58)[0] == 64, 'unsupported section header size')
        for index, section in enumerate(self.sections):
            raw = struct.unpack_from('<IIQQQQIIQQ', data, self.shoff + 64 * index)
            section.update(index=index, link=raw[6], info=raw[7], entry_size=raw[9],
                           header_file_offset=self.shoff + 64 * index)

    def named(self, name):
        _exact_str(name, "name")
        rows = [s for s in self.sections if s['name'] == name]
        need(len(rows) == 1, 'expected one section: ' + name)
        return rows[0]

    def content(self, section):
        _exact_dict(section, "section")
        _exact_value(section, "section")
        need(section['type'] != 8, 'NOBITS has no file bytes')
        return self.data[section['offset']:section['offset'] + section['size']]

    def virtual(self, address, size, code=False):
        _exact_int(address, "address", 1 << 128, -(1 << 128))
        _exact_int(size, "size", 1 << 128, -(1 << 128))
        _exact_bool(code, "code")
        need(isinstance(address, int) and size > 0, 'invalid virtual read')
        segments = [p for p in self.programs if p[0] == 1 and p[3] <= address
                    and address + size <= p[3] + p[5] and (not code or p[1] & 1)]
        sections = [s for s in self.sections if s['type'] != 8 and s['size']
                    and s['address'] <= address and address + size <= s['address'] + s['size']
                    and (not code or s['flags'] & 4)]
        need(len(segments) == len(sections) == 1, 'read lacks unique file-backed section/PT_LOAD')
        segment, section = segments[0], sections[0]
        offset = segment[2] + address - segment[3]
        need(offset == section['offset'] + address - section['address'], 'section/PT_LOAD disagreement')
        return self.data[offset:offset + size], offset, section

    def symbol(self, table_index, index):
        _exact_int(table_index, "table index", 1 << 128, -(1 << 128))
        _exact_int(index, "index", 1 << 128, -(1 << 128))
        need(0 <= table_index < len(self.sections), 'invalid symbol table index')
        table = self.sections[table_index]
        need(table['type'] in (2, 11) and table['entry_size'] == 24
             and table['size'] % 24 == 0 and 0 <= index < table['size'] // 24,
             'invalid symbol entry')
        offset = table['offset'] + index * 24
        name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', self.data, offset)
        need(table['link'] < len(self.sections), 'invalid symbol string table')
        strings = self.content(self.sections[table['link']]); end = strings.find(b'\0', name)
        need(0 <= name < len(strings) and end >= name, 'invalid symbol name')
        return {'name': strings[name:end].decode('utf-8'), 'info': info, 'other': other,
                'section_index': section, 'value': value, 'size': size,
                'file_offset': offset, 'symbol_index': index, 'symbol_table_index': table_index}

    def rela_rows(self, section):
        _exact_dict(section, "section")
        _exact_value(section, "section")
        need(section['type'] == 4 and section['entry_size'] == 24 and section['size'] % 24 == 0,
             'invalid RELA section')
        for offset in range(section['offset'], section['offset'] + section['size'], 24):
            address, info, addend = struct.unpack_from('<QQq', self.data, offset)
            yield {'offset': address, 'type': info & 0xffffffff, 'symbol_index': info >> 32,
                   'addend': addend, 'record_file_offset': offset,
                   'relocation_section': section['name'], 'target_section_index': section['info'],
                   'symbol_table_index': section['link']}

    def object_relocations(self, destination):
        _exact_dict(destination, "destination")
        _exact_value(destination, "destination")
        sections = [s for s in self.sections if s['type'] == 4 and s['info'] == destination['index']]
        need(len(sections) == 1, 'expected one object RELA section')
        rows = list(self.rela_rows(sections[0]))
        for row in rows:
            row['symbol'] = self.symbol(row['symbol_table_index'], row['symbol_index'])
        return rows


def selected_frame(image, expected_start, expected_size):
    """Only logarithmic index probes and this FDE/CIE; no global FDE census."""
    _exact_image(image)
    _exact_int(expected_start, "expected start", 1 << 128, -(1 << 128))
    _exact_int(expected_size, "expected size", 1 << 128, -(1 << 128))
    _exact_tables()
    header, frames = image.named('.eh_frame_hdr'), image.named('.eh_frame')
    raw = image.content(header)
    need(len(raw) >= 12 and raw[:4] == bytes([1, 0x1b, 0x03, 0x3b]), 'unsupported unwind header')
    count = struct.unpack_from('<I', raw, 8)[0]
    need(12 + count * 8 <= len(raw), 'truncated unwind index')
    low, high, probes = 0, count, []
    while low < high:
        index = (low + high) // 2
        value = header['address'] + struct.unpack_from('<i', raw, 12 + index * 8)[0]
        probes.append(index)
        if value < expected_start:
            low = index + 1
        else:
            high = index
    need(low < count, 'selected FDE start absent')
    entry = 12 + low * 8; start_delta, frame_delta = struct.unpack_from('<ii', raw, entry)
    need(header['address'] + start_delta == expected_start, 'selected FDE start absent')
    # Local neighbors are checked; the full digest, not an invented global census,
    # binds the rest of the established index.
    for neighbor in (low - 1, low + 1):
        if 0 <= neighbor < count:
            value = header['address'] + struct.unpack_from('<i', raw, 12 + neighbor * 8)[0]
            need(value < expected_start if neighbor < low else value > expected_start,
                 'selected unwind index neighborhood is not strict')
    fde_va = header['address'] + frame_delta
    fde_offset = frames['offset'] + fde_va - frames['address']
    need(frames['offset'] <= fde_offset and fde_offset + 4 <= frames['offset'] + frames['size'],
         'selected FDE outside .eh_frame')
    length = struct.unpack_from('<I', image.data, fde_offset)[0]
    # The supported zR record needs4B CIE displacement,4B begin,4B range,
    # and its one-byte zero augmentation length INSIDE the declared record.
    need(13 <= length < 0xffffffff and fde_offset + length + 4 <= frames['offset'] + frames['size'],
         'invalid selected FDE length')
    cie_delta, begin_delta, size = struct.unpack_from('<IiI', image.data, fde_offset + 4)
    need(image.data[fde_offset + 16] == 0, 'unsupported selected FDE augmentation length')
    need(fde_va + 8 + begin_delta == expected_start and size == expected_size,
         'selected FDE extent disagreement')
    cie_offset = fde_offset + 4 - cie_delta
    need(frames['offset'] <= cie_offset and cie_offset + 8 <= fde_offset, 'invalid selected CIE binding')
    cie_length, cie_id = struct.unpack_from('<II', image.data, cie_offset)
    need(cie_id == 0 and cie_length > 0 and cie_offset + cie_length + 4 <= fde_offset,
         'invalid selected CIE')
    cie = image.data[cie_offset:cie_offset + cie_length + 4]
    # Both selected FDEs use this observed zR CIE. Do not reinterpret arbitrary encodings.
    need(cie == bytes.fromhex('1400000000000000017a5200017810011b0c070890010000'),
         'selected CIE encoding/record changed')
    body, body_offset, section = image.virtual(expected_start, expected_size, code=True)
    return {'start': expected_start, 'end': expected_start + expected_size, 'bytes': expected_size,
            'body_file_offset': body_offset, 'body_sha256': sha(body), 'section': section['name'],
            'FDE_VA': fde_va, 'FDE_file_offset': fde_offset,
            'FDE_raw_sha256': sha(image.data[fde_offset:fde_offset + length + 4]),
            'FDE_raw_length_bytes': length + 4, 'FDE_range_file_offset': fde_offset + 12,
            'FDE_CIE_pointer_file_offset': fde_offset + 4,
            'FDE_augmentation_length_file_offset': fde_offset + 16,
            'FDE_declared_length_bytes': length, 'FDE_used_header_bytes': 17,
            'CIE_file_offset': cie_offset, 'CIE_raw_sha256': sha(cie),
            'CIE_encoding_file_offset': cie_offset + 16, 'CIE_raw_hex': cie.hex(),
            'index_entry_file_offset': header['offset'] + entry,
            'index_entries_consulted': len(probes) + 3, 'global_index_census_claimed': False}


def derive(target, archive):
    """Unqualified below-identity seam. Full identity admission is analyze's job."""
    _exact_bytes(target, "target")
    _exact_bytes(archive, "archive")
    _exact_tables()
    member, member_offset = archive_member(archive)
    source, image = Image(member, 1), Image(target, 3)
    parent, adapter = source.named(PARENT_SECTION), source.named(ADAPTER_SECTION)
    need(parent['size'] == 390 and adapter['size'] == 622, 'source function extents changed')
    need(bool(parent['flags'] & 4) and bool(adapter['flags'] & 4), 'source definitions are not executable')
    symbol_table = source.named('.symtab')
    definitions = []
    for section, size in ((parent, 390), (adapter, 622)):
        matches = []
        for index in range(symbol_table['size'] // 24):
            symbol = source.symbol(symbol_table['index'], index)
            if symbol['section_index'] == section['index'] and symbol['info'] & 15 == 2:
                matches.append(symbol)
        need(len(matches) == 1 and matches[0]['value'] == 0 and matches[0]['size'] == size
             and matches[0]['name'] == section['name'][len('.text.'):],
             'source function symbol/section definition changed')
        definitions.append(matches[0])
    source_parent = source.content(parent)
    frame = selected_frame(image, PARENT_START, PARENT_END - PARENT_START)
    adapter_frame = selected_frame(image, ADAPTER_START, ADAPTER_END - ADAPTER_START)
    target_parent, parent_offset, _ = image.virtual(PARENT_START, 390, code=True)
    rows = source.object_relocations(parent)
    need(len(rows) == len(FIELD_ROLES) and {r['offset'] for r in rows} == set(FIELD_ROLES),
         'source parent RELA field domain changed')
    literals, fields, got_slots, excluded = [], [], [], set()
    vtable_section = None
    for row in sorted(rows, key=lambda r: r['offset']):
        offset = row['offset']; kind, role, expected_literal = FIELD_ROLES[offset]
        need(row['type'] == kind and row['addend'] == -4, 'source parent RELA kind/addend changed')
        symbol = row['symbol']; index = symbol['section_index']
        need(0 < index < len(source.sections), 'source symbol is not a defined section')
        section = source.sections[index]
        need(not excluded.intersection(range(offset, offset + 4)), 'source RELA fields overlap')
        excluded.update(range(offset, offset + 4))
        destination = PARENT_START + offset + 4 + struct.unpack_from('<i', target_parent, offset)[0]
        field = {**row, 'role': role, 'field_width': 4,
                 'archive_record_file_offset': member_offset + row['record_file_offset'],
                 'target_field_file_offset': parent_offset + offset,
                 'target_field_VA': PARENT_START + offset, 'target_RIP_destination': destination,
                 'source_field_hex': source_parent[offset:offset + 4].hex(),
                 'target_field_hex': target_parent[offset:offset + 4].hex()}
        fields.append(field)
        if role == 'adapter':
            need(symbol['info'] & 15 == 2 and symbol['section_index'] == adapter['index']
                 and symbol['value'] == 0 and symbol['size'] == 622,
                 'source GOT symbol is not the selected adapter definition')
            got_slots.append(destination)
            continue
        need(symbol['info'] & 15 == 3 and symbol['value'] == 0 and section['type'] == 1,
             'source data symbol is not a section definition')
        expected = source.content(section)
        if role == 'literal':
            need(expected == expected_literal, 'source literal bytes changed')
        else:
            need(len(expected) == 48, 'source vtable byte extent changed')
            need(vtable_section is None, 'duplicate source vtable reference')
            vtable_section = section
        actual, file_offset, data_section = image.virtual(destination, len(expected))
        need(actual == expected, 'target literal/vtable raw data disagreement')
        data_row = {'parent_field_offset': offset, 'source_section_index': section['index'],
                    'source_section_name': section['name'], 'target_VA': destination,
                    'target_file_offset': file_offset, 'target_section': data_section['name'],
                    'bytes': len(actual), 'raw_hex': actual.hex(), 'sha256': sha(actual), 'raw_equal': True}
        if role == 'literal':
            literals.append(data_row)
        else:
            vtable = data_row
    need(len(excluded) == 36 and len(literals) == 6 and len(set(got_slots)) == 1,
         'selected parent comparison domains changed')
    need(all(source_parent[i] == target_parent[i] for i in range(390) if i not in excluded),
         'parent nonRELA code disagreement')
    source_pointers = source.object_relocations(vtable_section)
    need(len(source_pointers) == 3 and {r['offset'] for r in source_pointers} == {24, 32, 40},
         'source vtable RELA field domain changed')
    selected_source = []
    for row in source_pointers:
        symbol = row['symbol']; index = symbol['section_index']
        expected_kind = {24: 2, 32: 2, 40: 3}[row['offset']]
        need(row['type'] == 1 and row['addend'] == 0 and symbol['info'] & 15 == expected_kind
             and 0 < index < len(source.sections) and source.sections[index]['flags'] & 4
             and symbol['value'] == 0, 'source vtable pointer kind/symbol/addend changed')
        if row['offset'] == 24:
            need(index == adapter['index'] and symbol['size'] == 622,
                 'source selected vtable method is not the adapter')
            selected_source.append(row)
    need(len(selected_source) == 1, 'source selected adapter pointer is ambiguous')
    needed = {got_slots[0]} | {vtable['target_VA'] + r['offset'] for r in source_pointers}
    dynamic = {slot: [] for slot in needed}
    for row in image.rela_rows(image.named('.rela.dyn')):
        if row['offset'] in needed:
            dynamic[row['offset']].append(row)
    for slot, records in dynamic.items():
        need(len(records) == 1 and records[0]['type'] == 8 and records[0]['symbol_index'] == 0,
             'target pointer lacks one symbol-free RELATIVE record')
        raw_slot, slot_offset, slot_section = image.virtual(slot, 8)
        records[0].update(slot_file_offset=slot_offset, slot_section=slot_section['name'],
                          raw_slot_hex=raw_slot.hex())
        image.virtual(records[0]['addend'], 1, code=True)
    got = dynamic[got_slots[0]][0]
    need(got['addend'] == ADAPTER_START, 'selected GOT target is not the observed adapter')
    bindings = []
    for row in sorted(source_pointers, key=lambda r: r['offset']):
        slot = vtable['target_VA'] + row['offset']; actual = dynamic[slot][0]
        selected = row['offset'] == 24
        if selected:
            need(actual['addend'] == got['addend'], 'selected vtable/GOT adapter disagreement')
        bindings.append({'slot_VA': slot, 'source_RELA': row,
                         'archive_record_file_offset': member_offset + row['record_file_offset'],
                         'target_RELATIVE': actual, 'selected_630_adapter': selected,
                         'runtime_pointer_observed': False, 'further_behavior_qualified': False})
    vtable['pointer_bindings'] = bindings
    adapter_raw, _, _ = image.virtual(ADAPTER_START, 630, code=True)
    return {'schema': 'node115-field-adapter-drift-v1', 'identity_admitted': False,
            'target': {'bytes': len(target), 'sha256': sha(target), 'release': 115},
            'source_archive': {'bytes': len(archive), 'sha256': sha(archive), 'member': MEMBER,
                               'member_data_offset': member_offset, 'member_bytes': len(member),
                               'member_sha256': sha(member), 'function_definitions': definitions},
            'parent390': {'frame': frame, 'source_section': PARENT_SECTION,
                          'source_bytes': 390, 'target_bytes': 390, 'relocations': fields,
                          'actual_RELA_bytes': 36, 'nonRELA_bytes': 354,
                          'all_nonRELA_equal': True, 'raw_target_hex': target_parent.hex(),
                          'raw_source_sha256': sha(source_parent)},
            'parent_literal_references': literals, 'parent48B_vtable': vtable,
            'parent_GOT_to_adapter': {'slot_VA': got_slots[0], 'RELATIVE': got,
                                     'parent_field_offsets': [r['offset'] for r in fields if r['role'] == 'adapter']},
            'adapter630': {'frame': adapter_frame, 'source_bytes': 622, 'target_bytes': 630,
                           'extent_drift_bytes': 8, 'mask_transferred': False, 'compared_bytes': 0,
                           'behavior_transferred': False, 'raw_target_hex': adapter_raw.hex(),
                           'raw_target_sha256': sha(adapter_raw),
                           'source_section': ADAPTER_SECTION,
                           'source_sha256': sha(source.content(adapter))},
            'limits': ['Source-bound parent code/data correspondence only; no unique original compiler/source/type/ABI identity.',
                       'Adapter extent630 differs from source622: no mask, normalized byte-count or behavior transfer.',
                       'Other vtable callees and drifted adapter internal data/calls/behavior remain opaque.',
                       'RELATIVE addends are static loader inputs, not observed runtime pointer contents.',
                       'Selected indexed FDE lookups only; no global function census.',
                       'No captured execution/emulator/compiler/sourcebuild/new implementation/gate claim.']}


def analyze(target, archive):
    _exact_bytes(target, "target")
    _exact_bytes(archive, "archive")
    _exact_tables()
    authenticate_target(target); authenticate_archive(archive)
    member, _ = archive_member(archive)
    need(sha(member) == MEMBER_SHA256, 'authenticated archive member differs')
    result = derive(target, archive)
    result['identity_admitted'] = True
    return result


def generate(binary, libcore, output):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(libcore, "libcore")
    _exact_path_or_text(output, "output")
    _exact_tables()
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError('output already exists; preserve previous evidence')
    target, archive = Path(binary).read_bytes(), Path(libcore).read_bytes()
    result = analyze(target, archive)
    payload = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode('utf-8')
    output.mkdir(parents=True, exist_ok=False)
    with (output / 'records.json').open('xb') as handle:
        handle.write(payload)
    return result


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=TARGET)
    parser.add_argument('--libcore', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    generate(args.binary, args.libcore, args.output)


if __name__ == '__main__':
    main()
