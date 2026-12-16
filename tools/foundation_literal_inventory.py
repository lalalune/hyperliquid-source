#!/usr/bin/env python3
'''Re-derive the node #115 RE-015 hl-node literal inventory from pinned bytes.

The pinned target artifacts/node/115/hl-node is read in place. It is never
executed, copied or modified. Every value saved under
research/work-items/RE-015-node115-literal-inventory is derived again from
those bytes and compared field by field. Corruption controls alter a derived
record in memory and assert that the comparator rejects it.
'''
import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET = ROOT / TARGET_REL
PACKET = ROOT / 'research/work-items/RE-015-node115-literal-inventory'
EVIDENCE = PACKET / 'evidence.json'
EXPECTED_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LITERAL = b'hl-node'
SCAN_SECTIONS = ('.rodata', '.data.rel.ro', '.data')
PRINTED_HITS = 3
R_X86_64_RELATIVE = 8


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
    _exact_tuple(CONTROLS, "controls")
    _exact_path(EVIDENCE, "evidence")
    _exact_str(EXPECTED_SHA256, "expected sha256")
    _exact_bytes(LITERAL, "literal")
    _exact_path(PACKET, "packet")
    _exact_int(PRINTED_HITS, "printed hits", 1 << 512, -(1 << 512))
    _exact_path(ROOT, "root")
    _exact_int(R_X86_64_RELATIVE, "r x86 64 relative", 1 << 512, -(1 << 512))
    _exact_tuple(SCAN_SECTIONS, "scan sections")
    _exact_pinned(SCAN_SECTIONS, "scan sections")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_REL, "target rel")

def sha256_file(path):
    _exact_path_or_text(path, "path")
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_at(handle, offset, size):
    _exact_obj(handle, "handle")
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    handle.seek(offset)
    data = handle.read(size)
    if len(data) != size:
        raise AssertionError('short read at file offset 0x%x' % offset)
    return data


def parse_sections(handle):
    _exact_obj(handle, "handle")
    ident = read_at(handle, 0, 16)
    assert ident[:4] == b'\x7fELF', 'not an ELF file'
    assert ident[4] == 2, 'expected ELFCLASS64'
    assert ident[5] == 1, 'expected little-endian ELF'
    shoff = struct.unpack_from('<Q', read_at(handle, 0x28, 8))[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', read_at(handle, 0x3a, 6))
    assert shoff > 0 and shentsize >= 64, 'malformed section table'
    assert shnum > 0, 'no section headers'
    table = read_at(handle, shoff, shentsize * shnum)
    headers = []
    for index in range(shnum):
        fields = struct.unpack_from('<IIQQQQIIQQ', table, index * shentsize)
        headers.append({'name_off': fields[0], 'type': fields[1], 'addr': fields[3],
                        'offset': fields[4], 'size': fields[5], 'link': fields[6]})
    if shstrndx == 0xffff or shstrndx >= shnum:
        strtab_index = headers[0]['link']
    else:
        strtab_index = shstrndx
    strtab = headers[strtab_index]
    names = read_at(handle, strtab['offset'], strtab['size'])
    out = {}
    for header in headers:
        stop = names.find(b'\x00', header['name_off'])
        assert stop >= 0, 'malformed section name offset'
        name = names[header['name_off']:stop].decode('ascii', 'replace')
        if name not in out:
            out[name] = header
    return out


def derive():
    '''Derive every recorded packet value from the pinned target bytes.'''
    _exact_tables()
    assert TARGET.is_file(), 'missing pinned target %s' % TARGET
    size_bytes = TARGET.stat().st_size
    before = sha256_file(TARGET)
    assert before == EXPECTED_SHA256, 'target digest mismatch before read: %s' % before
    hits = []
    entries = 0
    addend_counts = {}
    with open(TARGET, 'rb') as handle:
        sections = parse_sections(handle)
        for name in SCAN_SECTIONS:
            assert name in sections, 'missing section %s' % name
        for name in SCAN_SECTIONS:
            section = sections[name]
            assert section['size'] > 0, 'empty section %s' % name
            blob = read_at(handle, section['offset'], section['size'])
            start = 0
            while True:
                found = blob.find(LITERAL, start)
                if found < 0:
                    break
                hits.append({'va': '0x%x' % (section['addr'] + found),
                             'file_offset': '0x%x' % (section['offset'] + found),
                             'section': name,
                             'bytes_hex': blob[found:found + len(LITERAL)].hex()})
                start = found + 1
        rela = sections.get('.rela.dyn')
        if rela is not None and rela['size']:
            blob = read_at(handle, rela['offset'], rela['size'])
            entries = len(blob) // 24
            for index in range(entries):
                fields = struct.unpack_from('<QQq', blob, index * 24)
                if (fields[1] & 0xffffffff) != R_X86_64_RELATIVE:
                    continue
                addend_counts[fields[2]] = addend_counts.get(fields[2], 0) + 1
    after = sha256_file(TARGET)
    assert after == EXPECTED_SHA256, 'target digest changed during read: %s' % after
    printed = []
    for hit in hits[:PRINTED_HITS]:
        record = dict(hit)
        record['relative_slots'] = addend_counts.get(int(hit['va'], 16), 0)
        printed.append(record)
    return {
        'target': {'path': TARGET_REL, 'sha256': before, 'size_bytes': size_bytes},
        'captured_code_executed': False,
        'sections': dict([(name, {'va_start': '0x%x' % sections[name]['addr'],
                                  'va_end': '0x%x' % (sections[name]['addr'] + sections[name]['size']),
                                  'file_offset': '0x%x' % sections[name]['offset'],
                                  'size': sections[name]['size']})
                          for name in SCAN_SECTIONS]),
        'rela_dyn': {'entries': entries,
                     'relative_relocations': sum(addend_counts.values())},
        'literal': {'token': LITERAL.decode('ascii'),
                    'token_hex': LITERAL.hex(),
                    'length': len(LITERAL),
                    'occurrences': len(hits),
                    'printed_occurrences': printed},
    }


def load_evidence():
    assert EVIDENCE.is_file(), 'missing packet evidence file %s' % EVIDENCE
    return json.loads(EVIDENCE.read_text(encoding='utf-8'))


def compare(recorded, derived):
    '''Return the list of fields whose saved value differs from the bytes.'''
    if type(recorded) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("recorded must be exact")
    if type(derived) not in (dict, list, tuple, str, int, float, bool, bytes, type(None)):
        raise ValueError("derived must be exact")
    if not isinstance(recorded, dict):
        return ['evidence record']
    problems = []
    if set(recorded) != set(derived):
        problems.append('evidence fields')
    if recorded.get('target') != derived['target']:
        problems.append('target identity')
    if recorded.get('captured_code_executed') is not False:
        problems.append('captured_code_executed')
    if recorded.get('sections') != derived['sections']:
        problems.append('section bounds')
    if recorded.get('rela_dyn') != derived['rela_dyn']:
        problems.append('rela.dyn counts')
    if recorded.get('literal') != derived['literal']:
        problems.append('literal record')
    return problems


def _flip_literal_byte(record):
    _exact_dict(record, "record")
    record['literal']['printed_occurrences'][0]['bytes_hex'] = '686c2d6e6f6466'


def _shift_second_va(record):
    _exact_dict(record, "record")
    record['literal']['printed_occurrences'][1]['va'] = '0x440f37'


def _claim_relative_slot(record):
    _exact_dict(record, "record")
    record['literal']['printed_occurrences'][2]['relative_slots'] = 1


def _drop_one_occurrence(record):
    _exact_dict(record, "record")
    record['literal']['occurrences'] = 4


def _add_relative_relocation(record):
    _exact_dict(record, "record")
    record['rela_dyn']['relative_relocations'] = record['rela_dyn']['relative_relocations'] + 1


def _shorten_rodata(record):
    _exact_dict(record, "record")
    record['sections']['.rodata']['va_end'] = '0xb9ea3f'


def _replace_digest(record):
    _exact_dict(record, "record")
    record['target']['sha256'] = '0' * 64


def _mark_executed(record):
    _exact_dict(record, "record")
    record['captured_code_executed'] = True


def _add_unrecorded_field(record):
    _exact_dict(record, "record")
    record['unverified_claim'] = 'not derived from pinned bytes'


CONTROLS = (('literal bytes', _flip_literal_byte),
            ('occurrence address', _shift_second_va),
            ('relative slot', _claim_relative_slot),
            ('occurrence count', _drop_one_occurrence),
            ('rela count', _add_relative_relocation),
            ('section bound', _shorten_rodata),
            ('target digest', _replace_digest),
            ('execution flag', _mark_executed),
            ('unrecorded field', _add_unrecorded_field))


def run_controls(derived):
    '''In-memory corruption controls: each altered copy must be rejected.'''
    _exact_dict(derived, "derived")
    _exact_tables()
    for label, mutate in CONTROLS:
        altered = copy.deepcopy(derived)
        mutate(altered)
        assert compare(altered, derived), 'corruption control was accepted: %s' % label
    return len(CONTROLS)


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description='node #115 RE-015 literal inventory')
    parser.add_argument('--output', default='', help='directory for a derived report')
    args = parser.parse_args(argv)
    derived = derive()
    recorded = load_evidence()
    problems = compare(recorded, derived)
    controls = run_controls(derived)
    literal = derived['literal']
    print('target_sha256: %s' % derived['target']['sha256'])
    print('size_bytes: %d' % derived['target']['size_bytes'])
    for name in SCAN_SECTIONS:
        section = derived['sections'][name]
        print('section %s: va=%s..%s file_offset=%s size=%d' % (
            name, section['va_start'], section['va_end'],
            section['file_offset'], section['size']))
    print('rela_dyn_entries: %d relative_relocations: %d' % (
        derived['rela_dyn']['entries'], derived['rela_dyn']['relative_relocations']))
    print('literal %s: occurrences=%d' % (literal['token'], literal['occurrences']))
    for record in literal['printed_occurrences']:
        print('  va=%s file_offset=%s section=%s bytes=%s relative_slots=%d' % (
            record['va'], record['file_offset'], record['section'],
            record['bytes_hex'], record['relative_slots']))
    print('corruption_controls: %d' % controls)
    if problems:
        for problem in problems:
            print('mismatch: %s' % problem)
        return 1
    print('evidence_matches_pinned_bytes: True')
    if args.output:
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        report = out / 'derived.json'
        report.write_text(json.dumps(derived, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        print('wrote: %s' % report)
    return 0


if __name__ == '__main__':
    sys.exit(main())
