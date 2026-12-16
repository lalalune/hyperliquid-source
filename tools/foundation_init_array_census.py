#!/usr/bin/env python3
"""RE-001 node #115 static-initializer census checker.

Re-derives the .init_array/.fini_array constructor census recorded in
research/work-items/RE-001-node115-init-array-census from the pinned node #115
target bytes. The target is read in place; it is never executed and never
copied. Exit status is nonzero when the packet is missing or incomplete, when
the target identity differs, or when a recorded value disagrees with the value
re-derived from those bytes.
"""

import hashlib
import json
import struct
from pathlib import Path

TARGET_SHA256 = (
    'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
)
TARGET_SIZE = 105896032
TARGET_PATH = Path('artifacts') / 'node' / '115' / 'hl-node'
PACKET_DIR = Path('research') / 'work-items' / 'RE-001-node115-init-array-census'
PACKET_FILES = ('README.md', 'evidence.json', 'init-array.txt', 'frames.txt')
R_X86_64_RELATIVE = 8
ELF64_SECTION = 64
ELF64_RELA = 24
EM_X86_64 = 62
SHT_RELA = 4
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15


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
    _exact_int(ELF64_RELA, "elf64 rela", 1 << 512, -(1 << 512))
    _exact_int(ELF64_SECTION, "elf64 section", 1 << 512, -(1 << 512))
    _exact_int(EM_X86_64, "em x86 64", 1 << 512, -(1 << 512))
    _exact_path(PACKET_DIR, "packet dir")
    _exact_tuple(PACKET_FILES, "packet files")
    _exact_pinned(PACKET_FILES, "packet files")
    _exact_int(R_X86_64_RELATIVE, "r x86 64 relative", 1 << 512, -(1 << 512))
    _exact_int(SHT_FINI_ARRAY, "sht fini array", 1 << 512, -(1 << 512))
    _exact_int(SHT_INIT_ARRAY, "sht init array", 1 << 512, -(1 << 512))
    _exact_int(SHT_RELA, "sht rela", 1 << 512, -(1 << 512))
    _exact_path(TARGET_PATH, "target path")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def hx(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return '0x' + format(value & 0xffffffffffffffff, 'x')


def load_sections(data):
    _exact_image_data(data, "data")
    assert data[:4] == b'\x7fELF' and data[4:7] == b'\x02\x01\x01', 'not ELFCLASS64 little-endian'
    assert struct.unpack_from('<H', data, 0x12)[0] == EM_X86_64, 'not EM_X86_64'
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    assert shentsize == ELF64_SECTION and shnum > 0 and shstrndx < shnum, 'unexpected section table'
    assert shoff + shnum * shentsize <= len(data), 'section table past end of file'
    entries = []
    for index in range(shnum):
        fields = struct.unpack_from('<IIQQQQIIQQ', data, shoff + index * shentsize)
        entries.append({
            'index': index,
            'name_off': fields[0],
            'type': fields[1],
            'flags': fields[2],
            'addr': fields[3],
            'offset': fields[4],
            'size': fields[5],
            'entsize': fields[9],
        })
    table = entries[shstrndx]
    assert table['offset'] + table['size'] <= len(data), 'section name table past end of file'
    names = data[table['offset']:table['offset'] + table['size']]
    for entry in entries:
        stop = names.find(b'\x00', entry['name_off'])
        assert stop >= 0, 'unterminated section name'
        entry['name'] = names[entry['name_off']:stop].decode('utf-8', 'replace')
    return entries


def section_table(entries):
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    table = {}
    for entry in entries:
        name = entry['name']
        if not name:
            continue
        assert name not in table, 'duplicate section name ' + name
        table[name] = entry
    return table


def relative_relocations(data, section):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    assert section['type'] == SHT_RELA and section['entsize'] == ELF64_RELA
    assert section['size'] % ELF64_RELA == 0, '.rela.dyn is not whole records'
    assert section['offset'] + section['size'] <= len(data), '.rela.dyn past end of file'
    found = {}
    count = section['size'] // ELF64_RELA
    for index in range(count):
        offset = section['offset'] + index * ELF64_RELA
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, offset)
        if (r_info & 0xffffffff) == R_X86_64_RELATIVE:
            found.setdefault(r_offset, []).append(r_addend & 0xffffffffffffffff)
    return found, count


def slot_records(data, section, expected_type, relocations):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    _exact_int(expected_type, "expected_type", 1 << 512, -(1 << 512))
    _exact_dict(relocations, "relocations")
    assert section['type'] == expected_type, section['name'] + ' has an unexpected section type'
    assert section['size'] % 8 == 0, section['name'] + ' size is not whole 8-byte slots'
    assert section['entsize'] in (0, 8), section['name'] + ' entry size is not 0 or 8'
    assert section['offset'] + section['size'] <= len(data), section['name'] + ' past end of file'
    count = section['size'] // 8
    words = struct.unpack_from('<%dQ' % count, data, section['offset'])
    records = []
    for index in range(count):
        va = section['addr'] + index * 8
        records.append({'index': index, 'va': va, 'word': words[index],
                        'relative': relocations.get(va, [])})
    return records


def slot_lines(section_name, records):
    _exact_str(section_name, "section_name")
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    lines = []
    for record in records:
        targets = record['relative']
        rendered = ','.join(hx(value) for value in targets) if targets else 'none'
        lines.append('slot %s[%d] va=%s word=%s relative=%s' % (
            section_name, record['index'], hx(record['va']),
            hx(record['word']), rendered))
    return lines


def digest_lines(lines):
    if type(lines) not in (list, tuple):
        raise ValueError("lines must be an exact list or tuple")
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('utf-8')).hexdigest()


def _leb(data, offset, end, signed):
    _exact_image_data(data, "data")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_bool(signed, "signed")
    value = 0
    shift = 0
    while True:
        assert offset < end, 'truncated LEB128'
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            if signed and byte & 0x40:
                value -= 1 << shift
            return value, offset
        assert shift <= 70, 'overlong LEB128'


def _read_encoded(data, offset, encoding, field_va, end):
    _exact_image_data(data, "data")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    _exact_int(field_va, "field_va", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    fmt = encoding & 0x0f
    if fmt in (0x01, 0x09):
        value, offset = _leb(data, offset, end, fmt == 0x09)
    else:
        sizes = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0a: 2, 0x0b: 4, 0x0c: 8}
        assert fmt in sizes, 'unsupported DW_EH_PE format 0x%x' % fmt
        size = sizes[fmt]
        assert offset + size <= end, 'truncated encoded pointer'
        if fmt in (0x0a, 0x0b, 0x0c):
            code = ('h', 'i', 'q')[size // 4]
        else:
            code = ('H', 'I', 'Q')[size // 4]
        value = struct.unpack_from('<' + code, data, offset)[0]
        offset += size
    application = encoding & 0x70
    if application == 0x10:
        value += field_va
    elif application:
        raise AssertionError('unsupported DW_EH_PE application 0x%x' % application)
    return value & 0xffffffffffffffff, offset


def _parse_cie(data, offset, end, va):
    _exact_image_data(data, "data")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    assert offset < end, 'truncated CIE'
    version = data[offset]
    assert version in (1, 3, 4), 'unsupported CIE version %d' % version
    stop = data.find(b'\x00', offset + 1, end)
    assert stop >= 0, 'unterminated CIE augmentation string'
    augmentation = data[offset + 1:stop].decode('latin-1')
    offset = stop + 1
    _, offset = _leb(data, offset, end, False)
    _, offset = _leb(data, offset, end, True)
    if version == 1:
        assert offset < end, 'truncated CIE return register'
        offset += 1
    else:
        _, offset = _leb(data, offset, end, False)
    encoding = 0x00
    if augmentation.startswith('z'):
        length, offset = _leb(data, offset, end, False)
        aug_end = offset + length
        assert aug_end <= end, 'CIE augmentation data past record end'
        position = offset
        for char in augmentation[1:]:
            if char == 'R':
                assert position < aug_end, 'truncated CIE FDE encoding'
                encoding = data[position]
                position += 1
            elif char == 'P':
                assert position < aug_end, 'truncated CIE personality encoding'
                pointer_encoding = data[position]
                position += 1
                _, position = _read_encoded(data, position, pointer_encoding, 0, aug_end)
            elif char == 'L':
                position += 1
            elif char not in ('S', 'B', 'G'):
                raise AssertionError('unsupported CIE augmentation %r' % char)
        assert position == aug_end, 'CIE augmentation length does not match its fields'
        offset = aug_end
    return {'va': va, 'encoding': encoding}


def parse_eh_frame(data, section):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    base = section['offset']
    stop = base + section['size']
    assert stop <= len(data), '.eh_frame past end of file'
    offset = base
    cies = {}
    frames = []
    while offset + 4 <= stop:
        va = section['addr'] + (offset - base)
        length = struct.unpack_from('<I', data, offset)[0]
        offset += 4
        if length == 0:
            break
        if length == 0xffffffff:
            assert offset + 8 <= stop, 'truncated extended .eh_frame length'
            length = struct.unpack_from('<Q', data, offset)[0]
            offset += 8
        body = offset
        record_end = body + length
        assert length >= 4 and record_end <= stop, '.eh_frame record past section end'
        (first,) = struct.unpack_from('<I', data, body)
        if first == 0:
            cies[va] = _parse_cie(data, body + 4, record_end, va)
        else:
            cie_va = section['addr'] + (body - base) - first
            cie = cies.get(cie_va)
            assert cie is not None, 'FDE references an unknown CIE'
            field_va = section['addr'] + (body + 4 - base)
            start, position = _read_encoded(data, body + 4, cie['encoding'], field_va, record_end)
            size, position = _read_encoded(data, position, cie['encoding'] & 0x0f, 0, record_end)
            assert size > 0, 'FDE reports an empty address range'
            frames.append({'start': start, 'end': start + size, 'cie': cie_va})
        offset = record_end
    frames.sort(key=lambda frame: (frame['start'], frame['end']))
    for index in range(1, len(frames)):
        assert frames[index - 1]['start'] != frames[index]['start'], 'duplicate FDE start address'
    return cies, frames


def fde_for(va, frames):
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    if type(frames) not in (list, tuple):
        raise ValueError("frames must be an exact list or tuple")
    low = 0
    high = len(frames)
    while low < high:
        middle = (low + high) // 2
        if frames[middle]['start'] <= va:
            low = middle + 1
        else:
            high = middle
    index = low - 1
    steps = 0
    while index >= 0 and steps < 32:
        frame = frames[index]
        if frame['start'] <= va < frame['end']:
            return frame
        index -= 1
        steps += 1
    return None


def frame_lines(section_name, records, frames):
    _exact_str(section_name, "section_name")
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    if type(frames) not in (list, tuple):
        raise ValueError("frames must be an exact list or tuple")
    lines = []
    covered = 0
    for record in records:
        frame = fde_for(record['va'], frames)
        if frame is None:
            lines.append('frame %s[%d] va=%s fde=none' % (
                section_name, record['index'], hx(record['va'])))
            continue
        covered += 1
        lines.append('frame %s[%d] va=%s fde=%s..%s bytes=%d' % (
            section_name, record['index'], hx(record['va']),
            hx(frame['start']), hx(frame['end']), frame['end'] - frame['start']))
    return lines, covered


def _array_summary(section, records, slot_text, frame_text, covered):
    _exact_dict(section, "section")
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    _exact_str(slot_text, "slot_text")
    _exact_str(frame_text, "frame_text")
    _exact_int(covered, "covered", 1 << 512, -(1 << 512))
    return {
        'va': hx(section['addr']),
        'offset': hx(section['offset']),
        'size': section['size'],
        'count': len(records),
        'covered_by_relative': sum(1 for record in records if record['relative']),
        'slots_sha256': digest_lines(slot_text),
        'frames_sha256': digest_lines(frame_text),
        'fde_covered': covered,
        'fde_missing': len(records) - covered,
    }


def derive(root):
    _exact_path_or_text(root, "root")
    _exact_tables()
    binary = root / TARGET_PATH
    assert binary.is_file(), 'missing pinned target ' + str(binary)
    data = binary.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == TARGET_SHA256, 'target digest mismatch: ' + digest
    assert len(data) == TARGET_SIZE, 'target size mismatch: %d' % len(data)
    sections = section_table(load_sections(data))
    names = ('.init_array', '.fini_array', '.rela.dyn', '.eh_frame')
    for name in names:
        assert name in sections, 'required section missing: ' + name
    relocations, rela_records = relative_relocations(data, sections['.rela.dyn'])
    init = slot_records(data, sections['.init_array'], SHT_INIT_ARRAY, relocations)
    fini = slot_records(data, sections['.fini_array'], SHT_FINI_ARRAY, relocations)
    cies, frames = parse_eh_frame(data, sections['.eh_frame'])
    lines = {
        'init_lines': slot_lines('.init_array', init),
        'fini_lines': slot_lines('.fini_array', fini),
    }
    lines['init_frames'], init_covered = frame_lines('.init_array', init, frames)
    lines['fini_frames'], fini_covered = frame_lines('.fini_array', fini, frames)
    derived = {
        'target_sha256': digest,
        'target_size': len(data),
        'sections': {},
        'rela_dyn': {'records': rela_records, 'relative_targets': len(relocations)},
        'eh_frame': {'cie_records': len(cies), 'fde_records': len(frames)},
        'init_array': _array_summary(sections['.init_array'], init,
                                     lines['init_lines'], lines['init_frames'], init_covered),
        'fini_array': _array_summary(sections['.fini_array'], fini,
                                     lines['fini_lines'], lines['fini_frames'], fini_covered),
    }
    for name in names:
        entry = sections[name]
        derived['sections'][name] = {
            'index': entry['index'],
            'type': entry['type'],
            'flags': hx(entry['flags']),
            'addr': hx(entry['addr']),
            'offset': hx(entry['offset']),
            'size': entry['size'],
            'entsize': entry['entsize'],
        }
    return derived, lines


def compare(path, recorded, derived, mismatches):
    _exact_str(path, "path")
    if type(recorded) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("recorded must be exact")
    if type(derived) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("derived must be exact")
    if type(mismatches) not in (list, tuple):
        raise ValueError("mismatches must be an exact list or tuple")
    if isinstance(derived, dict):
        if not isinstance(recorded, dict):
            mismatches.append((path, recorded, derived))
            return
        for key in sorted(derived):
            compare(path + '.' + key, recorded.get(key, '<missing>'), derived[key], mismatches)
        return
    if recorded != derived:
        mismatches.append((path, recorded, derived))


def comparator_controls():
    probe = []
    compare('control', {'value': 1}, {'value': 2}, probe)
    assert len(probe) == 1, 'comparator did not report a changed scalar'
    probe = []
    compare('control', {'value': 1}, {'value': 1}, probe)
    assert not probe, 'comparator reported an identical scalar'
    probe = []
    compare('control', {}, {'value': 1}, probe)
    assert len(probe) == 1, 'comparator did not report a missing record'


def digest_controls(lines):
    _exact_dict(lines, "lines")
    for key in sorted(lines):
        body = lines[key]
        mutated = list(body)
        mutated[0] = mutated[0] + 'x'
        assert digest_lines(mutated) != digest_lines(body), 'record digest does not bind ' + key


def _line_slot(line):
    _exact_str(line, "line")
    head = line.partition('] ')[0]
    section, _, index = head.rpartition('[')
    assert section, 'excerpt line has no slot index: ' + line
    assert index.isdigit(), 'excerpt line index is not numeric: ' + line
    return section, int(index)


def check_excerpts(packet, lines, recorded, mismatches):
    _exact_path_or_text(packet, "packet")
    _exact_dict(lines, "lines")
    _exact_dict(recorded, "recorded")
    if type(mismatches) not in (list, tuple):
        raise ValueError("mismatches must be an exact list or tuple")
    allowed = {
        'init-array.txt': set(lines['init_lines']),
        'frames.txt': set(lines['init_frames'] + lines['fini_frames']),
    }
    for name in ('init-array.txt', 'frames.txt'):
        text = (packet / name).read_text(encoding='utf-8')
        body = [line.rstrip() for line in text.splitlines() if line.strip()]
        assert body, name + ' records no observed line'
        assert len(body) <= 64, name + ' is longer than the bounded excerpt'
        last = {}
        for line in body:
            assert line in allowed[name], name + ' line is not derived from the target: ' + line
            section, index = _line_slot(line)
            assert last.get(section, -1) < index, name + ' lines are not in increasing order: ' + line
            last[section] = index
        entry = recorded.get('excerpts')
        assert isinstance(entry, dict) and name in entry, 'evidence.json lacks excerpts.' + name
        if entry[name] != len(body):
            mismatches.append(('excerpts.' + name, entry[name], len(body)))


def main():
    _exact_tables()
    root = Path(__file__).resolve().parents[1]
    derived, lines = derive(root)
    print('target path ' + str(TARGET_PATH))
    print('target sha256 ' + derived['target_sha256'])
    print('target size %d' % derived['target_size'])
    for name in ('.init_array', '.fini_array', '.rela.dyn', '.eh_frame'):
        entry = derived['sections'][name]
        print('section %s index=%d type=%d flags=%s addr=%s offset=%s size=%d entsize=%d' % (
            name, entry['index'], entry['type'], entry['flags'], entry['addr'],
            entry['offset'], entry['size'], entry['entsize']))
    print('rela.dyn records %d relative targets %d' % (
        derived['rela_dyn']['records'], derived['rela_dyn']['relative_targets']))
    print('.eh_frame cie_records %d fde_records %d' % (
        derived['eh_frame']['cie_records'], derived['eh_frame']['fde_records']))
    for name in ('init_array', 'fini_array'):
        entry = derived[name]
        print('%s count=%d size=%d covered_by_relative=%d fde_covered=%d fde_missing=%d' % (
            name, entry['count'], entry['size'], entry['covered_by_relative'],
            entry['fde_covered'], entry['fde_missing']))
        print(name + ' slots_sha256 ' + entry['slots_sha256'])
        print(name + ' frames_sha256 ' + entry['frames_sha256'])
    for line in lines['init_lines'][:8]:
        print(line)
    for line in lines['init_lines'][-4:]:
        print(line)
    for line in lines['init_frames'][:6]:
        print(line)
    for line in lines['fini_lines']:
        print(line)
    for line in lines['fini_frames']:
        print(line)
    packet = root / PACKET_DIR
    for name in PACKET_FILES:
        print('packet file ' + name + ' present=' + str((packet / name).is_file()))
    missing = [name for name in PACKET_FILES if not (packet / name).is_file()]
    assert not missing, 'evidence packet is incomplete, missing: ' + ', '.join(missing)
    try:
        recorded = json.loads((packet / 'evidence.json').read_text(encoding='utf-8'))
    except ValueError as error:
        raise AssertionError('evidence.json is not valid JSON: ' + str(error))
    assert isinstance(recorded, dict), 'evidence.json must hold an object'
    mismatches = []
    compare('evidence', recorded, derived, mismatches)
    check_excerpts(packet, lines, recorded, mismatches)
    comparator_controls()
    digest_controls(lines)
    for path, was, now in mismatches:
        print('MISMATCH %s recorded=%r derived=%r' % (path, was, now))
    assert not mismatches, '%d recorded value(s) disagree with the target bytes' % len(mismatches)
    print('packet verified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
