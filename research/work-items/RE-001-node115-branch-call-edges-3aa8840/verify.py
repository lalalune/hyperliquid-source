#!/usr/bin/env python3
"""Verify one node #115 branch-conditioned direct-call path from pinned bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
SOURCE = 0x3aa8840
SOURCE_END = 0x3aa887f
CALLS = {0x3aa885d: 0x3b62630, 0x3aa8875: 0x3b676e0}
ERROR_CONTEXT_LEA = 0x3aa8869
ERROR_VALUE_LEA = 0x3aa8870
STATIC_CONTEXT = 0x646fb38
BYTE = re.compile(r'^[0-9a-fA-F]{2}$')
ROW = re.compile(r'^\s*([0-9a-fA-F]+):\s*(.*?)\s*$')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402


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
    if type(BYTE).__name__ != "Pattern":
        raise ValueError("byte must be an exact pattern")
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(ERROR_CONTEXT_LEA, "error context lea", 1 << 512, -(1 << 512))
    _exact_int(ERROR_VALUE_LEA, "error value lea", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_path(ROOT, "root")
    if type(ROW).__name__ != "Pattern":
        raise ValueError("row must be an exact pattern")
    _exact_int(SOURCE, "source", 1 << 512, -(1 << 512))
    _exact_int(SOURCE_END, "source end", 1 << 512, -(1 << 512))
    _exact_int(STATIC_CONTEXT, "static context", 1 << 512, -(1 << 512))
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def sha256(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def section_named(section_rows, name):
    if type(section_rows) not in (list, tuple):
        raise ValueError("section_rows must be an exact list or tuple")
    _exact_str(name, "name")
    matches = [row for row in section_rows if row['name'] == name and row['type'] != 8]
    if len(matches) != 1:
        raise AssertionError('expected one file-backed %s section' % name)
    return matches[0]


def get_fde(fdes, address):
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    matches = [row for row in fdes if row['start'] == address]
    if len(matches) != 1:
        raise AssertionError('expected one FDE at %x, found %d' % (address, len(matches)))
    return matches[0]


def fde_evidence(data, text, fde):
    _exact_image_data(data, "data")
    _exact_dict(text, "text")
    _exact_dict(fde, "fde")
    start, end = fde['start'], fde['end']
    if not text['address'] <= start < end <= text['address'] + text['size']:
        raise AssertionError('FDE outside .text: %x..%x' % (start, end))
    offset = text['offset'] + start - text['address']
    body = data[offset:offset + end - start]
    if len(body) != end - start:
        raise AssertionError('short FDE body at %x' % start)
    return {
        'start': hex(start), 'end': hex(end), 'length': len(body),
        'sha256': sha256(body), 'fde_offset': hex(fde['fde']),
        'cie_offset': hex(fde['cie']), 'raw_fde_sha256': sha256(
            data[fde['fde']:fde['fde'] + 4 + struct.unpack_from('<I', data, fde['fde'])[0]]),
    }, body


def disassembly(target, start, end):
    _exact_path(target, "target")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    objdump = shutil.which('objdump')
    if not objdump:
        raise AssertionError('objdump is required for the bounded call-path listing')
    try:
        display = target.resolve().relative_to(ROOT.resolve())
        cwd = ROOT
    except ValueError:
        display, cwd = target.resolve(), None
    command = [objdump, '-d', '--start-address=0x%x' % start,
               '--stop-address=0x%x' % end, str(display)]
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise AssertionError('objdump failed: %s' % result.stderr.strip())
    instructions = []
    decoded = bytearray()
    for line in result.stdout.splitlines():
        match = ROW.match(line)
        if not match:
            continue
        fields = match.group(2).split()
        byte_count = 0
        while byte_count < len(fields) and BYTE.fullmatch(fields[byte_count]):
            byte_count += 1
        if not byte_count:
            continue
        raw = bytes.fromhex(''.join(fields[:byte_count]))
        decoded.extend(raw)
        if byte_count < len(fields):
            instructions.append({'address': int(match.group(1), 16),
                                 'bytes': raw.hex(), 'text': ' '.join(fields[byte_count:])})
    cursor = start
    for row in instructions:
        if row['address'] != cursor:
            raise AssertionError('disassembly instruction gap or overlap at %x' % cursor)
        cursor += len(bytes.fromhex(row['bytes']))
    if cursor != end:
        raise AssertionError('disassembly instruction rows do not reach FDE end')
    body_offset = file_offset_for_va(target, start)
    if bytes(decoded) != target.read_bytes()[body_offset:body_offset + end - start]:
        raise AssertionError('objdump bytes do not exactly cover source FDE')
    if not instructions or instructions[0]['address'] != start:
        raise AssertionError('source FDE disassembly does not begin at its entry')
    return result.stdout, instructions


def file_offset_for_va(target, address):
    _exact_path_or_text(target, "target")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    data = Path(target).read_bytes()
    rows = sections(data)
    text = section_named(rows, '.text')
    if not text['address'] <= address < text['address'] + text['size']:
        raise AssertionError('address outside .text: %x' % address)
    return text['offset'] + address - text['address']


def rel32_target(site, encoding):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_image_data(encoding, "encoding")
    if len(encoding) != 5 or encoding[0] != 0xe8:
        raise AssertionError('expected direct rel32 CALL at %x' % site)
    return site + 5 + struct.unpack('<i', encoding[1:])[0]


def relative_target(site, encoding, opcode):
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_image_data(encoding, "encoding")
    _exact_int(opcode, "opcode", 1 << 512, -(1 << 512))
    if len(encoding) != 2 or encoding[0] != opcode:
        raise AssertionError('unexpected short branch encoding at %x' % site)
    return site + 2 + struct.unpack('<b', encoding[1:])[0]


def derive(target=TARGET):
    _exact_path_or_text(target, "target")
    target = Path(target)
    if target.stat().st_size != TARGET_SIZE:
        raise AssertionError('target size mismatch')
    data = target.read_bytes()
    if sha256(data) != TARGET_SHA256:
        raise AssertionError('target SHA-256 mismatch')
    section_rows = sections(data)
    text = section_named(section_rows, '.text')
    relro = section_named(section_rows, '.data.rel.ro')
    _, fdes = eh_frame_records(data, section_rows)
    source_fde = get_fde(fdes, SOURCE)
    source, body = fde_evidence(data, text, source_fde)
    if source['end'] != hex(SOURCE_END):
        raise AssertionError('source FDE end mismatch')

    listing, instructions = disassembly(target, SOURCE, SOURCE_END)
    by_address = {row['address']: row for row in instructions}
    if len(by_address) != len(instructions):
        raise AssertionError('duplicate disassembly instruction address')
    call_rows = [row for row in instructions if re.search(r'\bcallq?\b', row['text'])]
    if {row['address'] for row in call_rows} != set(CALLS):
        raise AssertionError('direct call-site set differs from the expected source path')

    edges = []
    for site, expected_target in CALLS.items():
        row = by_address[site]
        encoding = bytes.fromhex(row['bytes'])
        target_va = rel32_target(site, encoding)
        if target_va != expected_target:
            raise AssertionError('call target mismatch at %x: %x' % (site, target_va))
        target_fde = get_fde(fdes, target_va)
        callee, _ = fde_evidence(data, text, target_fde)
        edges.append({'site': hex(site), 'instruction_bytes': encoding.hex(),
                      'target': hex(target_va), 'target_fde': callee})

    # Check branch destinations and the error-helper argument address from bytes.
    branch_expectations = {
        0x3aa8846: (bytes.fromhex('7503'), 0x3aa884b),
        0x3aa884f: (bytes.fromhex('740c'), 0x3aa885d),
        0x3aa8854: (bytes.fromhex('7513'), 0x3aa8869),
        0x3aa885b: (bytes.fromhex('750c'), 0x3aa8869),
    }
    for site, (encoding, expected_target) in branch_expectations.items():
        offset = site - SOURCE
        actual = body[offset:offset + len(encoding)]
        if actual != encoding:
            raise AssertionError('conditional-branch bytes changed at %x' % site)
        opcode = encoding[0]
        if relative_target(site, actual, opcode) != expected_target:
            raise AssertionError('conditional-branch target mismatch at %x' % site)
    context_bytes = body[ERROR_CONTEXT_LEA - SOURCE:ERROR_CONTEXT_LEA - SOURCE + 7]
    value_bytes = body[ERROR_VALUE_LEA - SOURCE:ERROR_VALUE_LEA - SOURCE + 5]
    if context_bytes[:3] != bytes.fromhex('488d15') or len(context_bytes) != 7:
        raise AssertionError('unexpected error-context LEA at %x' % ERROR_CONTEXT_LEA)
    context_target = ERROR_CONTEXT_LEA + 7 + struct.unpack('<i', context_bytes[3:])[0]
    if context_target != STATIC_CONTEXT:
        raise AssertionError('error-context address mismatch')
    if value_bytes != bytes.fromhex('488d742407'):
        raise AssertionError('unexpected error-value LEA at %x' % ERROR_VALUE_LEA)
    if not relro['address'] <= context_target < relro['address'] + relro['size']:
        raise AssertionError('error-context reference outside .data.rel.ro')
    data_offset = relro['offset'] + context_target - relro['address']
    context = data[data_offset:data_offset + 32]

    evidence = {
        'target': {'sha256': TARGET_SHA256, 'size': TARGET_SIZE,
                   'release': 'node #115 Linux x86-64'},
        'source_fde': source,
        'observed_dispatch': {
            'input_read': {'address': '0x3aa8840', 'bytes': '0fb607',
                           'statement': 'zero-extend one byte from the initial RDI address'},
            'branches': [
                {'site': '0x3aa8846', 'bytes': '7503', 'predicate': 'input byte is not 0x16',
                 'taken_to': '0x3aa884b', 'fallthrough_to': '0x3aa8848'},
                {'site': '0x3aa884f', 'bytes': '740c', 'predicate': 'input byte is 0x12',
                 'taken_to': '0x3aa885d'},
                {'site': '0x3aa8854', 'bytes': '7513', 'predicate': 'input byte is not 0x15',
                 'taken_to': '0x3aa8869'},
                {'site': '0x3aa885b', 'bytes': '750c', 'predicate': 'qword at initial RDI + 0x18 is nonzero',
                 'taken_to': '0x3aa8869'},
            ],
            'direct_calls': edges,
            'error_helper_arguments': {
                'rdi': 'initial RDI value is not overwritten before the call',
                'rsi': {'site': hex(ERROR_VALUE_LEA), 'bytes': value_bytes.hex(),
                        'addressing': 'current RSP + 7'},
                'rdx': {'site': hex(ERROR_CONTEXT_LEA), 'bytes': context_bytes.hex(),
                        'target': hex(context_target), 'section': '.data.rel.ro',
                        'window_hex': context.hex(), 'window_sha256': sha256(context)},
            },
            'excluded_cases': ['input byte 0x16 reaches the zero-return branch before either call'],
        },
    }
    version_result = subprocess.run([shutil.which('objdump') or 'objdump', '--version'],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    tool = {'objdump': version_result.stdout.splitlines()[0] if version_result.stdout else 'unknown',
            'parser': 'tools/elf_index.py + tools/fde_extents.py + relative-branch byte checks'}
    return evidence, listing, tool


def manifest(packet):
    _exact_path(packet, "packet")
    files = sorted(path for path in packet.iterdir() if path.is_file() and path.name != 'MANIFEST.sha256')
    lines = ['%s  %s' % (sha256(path.read_bytes()), path.name) for path in files]
    return '\n'.join(lines) + '\n'


def captured_listing_bytes(listing, start, end):
    """Check retained addresses/bytes without depending on provider spelling."""
    _exact_str(listing, "listing")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    decoded = bytearray()
    cursor = start
    for line in listing.splitlines():
        match = ROW.match(line)
        if not match:
            continue
        fields = match.group(2).split()
        count = 0
        while count < len(fields) and BYTE.fullmatch(fields[count]):
            count += 1
        if not count:
            continue
        if int(match.group(1), 16) != cursor:
            raise AssertionError('saved disassembly address gap or overlap')
        raw = bytes.fromhex(''.join(fields[:count]))
        decoded.extend(raw)
        cursor += len(raw)
    if cursor != end:
        raise AssertionError('saved disassembly does not cover the source FDE')
    return bytes(decoded)


def verify(packet=PACKET, target=TARGET, exact_capture=False):
    if packet is not None:
        _exact_path_or_text(packet, "packet")
    if target is not None:
        _exact_path_or_text(target, "target")
    _exact_bool(exact_capture, "exact_capture")
    _exact_tables()
    packet, target = Path(packet), Path(target)
    evidence, listing, tool = derive(target)
    saved_evidence = json.loads((packet / 'edges.json').read_text(encoding='utf-8'))
    if saved_evidence != evidence:
        raise AssertionError('saved edge evidence differs from target-derived records')
    saved_listing = (packet / 'window.txt').read_text(encoding='utf-8')
    offset = file_offset_for_va(target, SOURCE)
    if captured_listing_bytes(saved_listing, SOURCE, SOURCE_END) != target.read_bytes()[offset:offset + SOURCE_END - SOURCE]:
        raise AssertionError('saved disassembly bytes differ from target')
    saved_tool = json.loads((packet / 'tools.json').read_text(encoding='utf-8'))
    if (not isinstance(saved_tool.get('objdump'), str) or not saved_tool['objdump']
            or saved_tool.get('parser') != tool['parser']):
        raise AssertionError('invalid saved tool provenance')
    if exact_capture:
        if saved_tool != tool:
            raise AssertionError('exact capture requires the recorded decoder version')
        if saved_listing != listing:
            raise AssertionError('saved disassembly formatting differs from exact capture')
    if (packet / 'MANIFEST.sha256').read_text(encoding='utf-8') != manifest(packet):
        raise AssertionError('packet manifest differs from packet contents')
    return evidence


def write_packet(packet=PACKET, target=TARGET):
    _exact_path_or_text(packet, "packet")
    _exact_path_or_text(target, "target")
    packet = Path(packet)
    evidence, listing, tool = derive(target)
    if packet.resolve() == PACKET.resolve() and (PACKET / 'tools.json').is_file():
        saved_tool = json.loads((PACKET / 'tools.json').read_text(encoding='utf-8'))
        if saved_tool != tool or (PACKET / 'window.txt').read_text(encoding='utf-8') != listing:
            raise AssertionError('preserve the historical capture; use --write --out with a separate directory')
    packet.mkdir(parents=True, exist_ok=True)
    (packet / 'edges.json').write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    (packet / 'window.txt').write_text(listing, encoding='utf-8')
    (packet / 'tools.json').write_text(json.dumps(tool, indent=2) + '\n', encoding='utf-8')
    (packet / 'MANIFEST.sha256').write_text(manifest(packet), encoding='utf-8')
    return evidence


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--exact-capture', action='store_true',
                        help='also require the historical decoder and its exact formatting')
    args = parser.parse_args()
    evidence = write_packet(args.out) if args.write else verify(exact_capture=args.exact_capture)
    historical = json.loads((PACKET / 'tools.json').read_text(encoding='utf-8'))['objdump']
    current = subprocess.check_output([shutil.which('objdump') or 'objdump', '--version'], text=True).splitlines()[0]
    if historical != current:
        print('capture decoder: %s; current decoder: %s; bytes and semantic records verified' % (historical, current))
    print('verified source=%s..%s direct_calls=%d' %
          (evidence['source_fde']['start'], evidence['source_fde']['end'],
           len(evidence['observed_dispatch']['direct_calls'])))


if __name__ == '__main__':
    main()
