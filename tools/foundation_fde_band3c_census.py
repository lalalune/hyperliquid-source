#!/usr/bin/env python3
"""Re-derive the node #115 FDE census for .text starts in band 3c."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / 'artifacts/node/115/hl-node'
PACKET = ROOT / 'research/work-items/RE-001-node115-fde-band3c-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
PACKET_NAME = 'RE-001-node115-fde-band3c-census'
BAND_START = 0x3A80000
BAND_END = 0x3AC0000
REQUIRED = ('README.md', 'evidence.json', 'frames.txt', 'window.txt', 'tools.json', 'MANIFEST.sha256')
ADDRESS_LINE = re.compile(r'^\s*([0-9a-fA-F]+):\s*(.*?)\s*$')
BYTE_TOKEN = re.compile(r'^[0-9a-fA-F]{2}$')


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
    if type(ADDRESS_LINE).__name__ != "Pattern":
        raise ValueError("address line must be an exact pattern")
    _exact_int(BAND_END, "band end", 1 << 512, -(1 << 512))
    _exact_int(BAND_START, "band start", 1 << 512, -(1 << 512))
    if type(BYTE_TOKEN).__name__ != "Pattern":
        raise ValueError("byte token must be an exact pattern")
    _exact_path(PACKET, "packet")
    _exact_str(PACKET_NAME, "packet name")
    _exact_tuple(REQUIRED, "required")
    _exact_pinned(REQUIRED, "required")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def sha256(data):
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    _exact_path_or_text(path, "path")
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def run(command, cwd=None):
    if type(command) not in (list, tuple):
        raise ValueError("command must be an exact list or tuple")
    if cwd is not None:
        _exact_path_or_text(cwd, "cwd")
    result = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise AssertionError('command failed: %s: %s' % (' '.join(command), result.stderr.strip()))
    return result.stdout


def target_sections(data):
    _exact_image_data(data, "data")
    found = sections(data)
    text = [section for section in found if section['name'] == '.text' and section['type'] != 8]
    frames = [section for section in found if section['name'] == '.eh_frame' and section['type'] != 8]
    if len(text) != 1 or len(frames) != 1:
        raise AssertionError('expected unique file-backed .text and .eh_frame sections')
    return found, text[0], frames[0]


def checked_rows(data, found, text):
    _exact_image_data(data, "data")
    if type(found) not in (list, tuple):
        raise ValueError("found must be an exact list or tuple")
    _exact_dict(text, "text")
    _, fdes = eh_frame_records(data, found)
    rows = sorted((fde for fde in fdes if BAND_START <= fde['start'] < BAND_END),
                  key=lambda fde: (fde['start'], fde['end'], fde['fde']))
    if not rows:
        raise AssertionError('no FDE starts in band 3c')
    previous = None
    for fde in rows:
        start, end = fde['start'], fde['end']
        if end <= start:
            raise AssertionError('empty FDE: %x..%x' % (start, end))
        if not text['address'] <= start < end <= text['address'] + text['size']:
            raise AssertionError('FDE outside .text: %x..%x' % (start, end))
        if previous is not None:
            if start == previous['start']:
                raise AssertionError('duplicate FDE start: %x' % start)
            if start < previous['end']:
                raise AssertionError('overlapping FDE ranges: %x < %x' % (start, previous['end']))
        previous = fde
    return rows


def record_bytes(data, section, address):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    _exact_int(address, "address", 1 << 512, -(1 << 512))
    offset = section['offset'] + address - section['address']
    if offset < section['offset'] or offset + 4 > section['offset'] + section['size']:
        raise AssertionError('DWARF record header outside section: %x' % address)
    length = struct.unpack_from('<I', data, offset)[0]
    if length in (0, 0xFFFFFFFF) or offset + 4 + length > section['offset'] + section['size']:
        raise AssertionError('unsupported or truncated DWARF record: %x' % address)
    return data[offset:offset + 4 + length]


def objdump_rows(text):
    """Yield address, bytes, and whether a row contains decoded instruction text."""
    _exact_str(text, "text")
    for line in text.splitlines():
        match = ADDRESS_LINE.match(line)
        if not match:
            continue
        fields = match.group(2).split()
        byte_count = 0
        while byte_count < len(fields) and BYTE_TOKEN.fullmatch(fields[byte_count]):
            byte_count += 1
        if byte_count == 0:
            continue
        yield (int(match.group(1), 16), bytes.fromhex(''.join(fields[:byte_count])),
               byte_count < len(fields))


def parse_objdump(text):
    """Count mnemonic-bearing address rows; byte-only continuation rows are not instructions."""
    _exact_str(text, "text")
    instruction_addresses = []
    decoded_bytes = 0
    for address, raw, has_instruction in objdump_rows(text):
        decoded_bytes += len(raw)
        if has_instruction:
            instruction_addresses.append(address)
    return instruction_addresses, decoded_bytes


def disassemble(target, start, end):
    _exact_path_or_text(target, "target")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    objdump = shutil.which('objdump')
    if not objdump:
        raise AssertionError('objdump is required to derive instruction counts')
    resolved = Path(target).resolve()
    try:
        display_path = str(resolved.relative_to(ROOT.resolve()))
        cwd = ROOT
    except ValueError:
        display_path = str(resolved)
        cwd = None
    output = run([objdump, '-d', '--start-address=0x%x' % start,
                  '--stop-address=0x%x' % end, display_path], cwd=cwd)
    addresses, decoded_bytes = parse_objdump(output)
    if decoded_bytes != end - start:
        raise AssertionError('objdump decoded %d bytes for %x..%x (%d expected)' %
                             (decoded_bytes, start, end, end - start))
    if not addresses:
        raise AssertionError('objdump decoded no instructions for %x..%x' % (start, end))
    if addresses[0] != start or any(not start <= address < end for address in addresses):
        raise AssertionError('instruction addresses escape FDE %x..%x' % (start, end))
    return output, len(addresses), decoded_bytes


def derive(target):
    _exact_path_or_text(target, "target")
    _exact_tables()
    target = Path(target)
    if target.stat().st_size != TARGET_SIZE:
        raise AssertionError('target size mismatch')
    data = target.read_bytes()
    target_sha = sha256(data)
    if target_sha != TARGET_SHA256:
        raise AssertionError('target SHA-256 mismatch: %s' % target_sha)
    found, text, frame_section = target_sections(data)
    rows = checked_rows(data, found, text)
    evidence_rows = []
    raw_frame_lines = []
    for fde in rows:
        start, end = fde['start'], fde['end']
        offset = text['offset'] + start - text['address']
        body = data[offset:offset + end - start]
        if len(body) != end - start:
            raise AssertionError('short body for FDE %x..%x' % (start, end))
        _, instruction_count, decoded_bytes = disassemble(target, start, end)
        fde_raw = record_bytes(data, frame_section, fde['fde'])
        cie_raw = record_bytes(data, frame_section, fde['cie'])
        evidence_rows.append({
            'fde_va': hex(fde['fde']), 'cie_va': hex(fde['cie']),
            'start': hex(start), 'end': hex(end), 'body_size': len(body),
            'body_sha256': sha256(body), 'instruction_count': instruction_count,
            'decoded_bytes': decoded_bytes, 'fde_sha256': sha256(fde_raw),
            'cie_sha256': sha256(cie_raw),
        })
        raw_frame_lines.append('fde=%s cie=%s range=%s..%s bytes=%d fde_raw=%s' %
                               (hex(fde['fde']), hex(fde['cie']), hex(start), hex(end),
                                len(fde_raw), fde_raw.hex()))
    smallest = min(evidence_rows, key=lambda row: (row['body_size'], int(row['start'], 16)))
    start, end = int(smallest['start'], 16), int(smallest['end'], 16)
    window_bytes = min(16, end - start)
    offset = text['offset'] + start - text['address']
    prologue = data[offset:offset + window_bytes]
    window_output, _, _ = disassemble(target, start, min(end, start + 64))
    version_line = run([shutil.which('objdump') or 'objdump', '--version']).splitlines()[0]
    evidence = {
        'packet': PACKET_NAME, 'target': 'node115', 'target_size': TARGET_SIZE,
        'target_sha256': target_sha, 'component_allocation': 'foundation',
        'band': {'start': hex(BAND_START), 'end': hex(BAND_END), 'rule': 'FDE start in half-open band'},
        'text': {'address': hex(text['address']), 'offset': hex(text['offset']), 'size': hex(text['size'])},
        'fde_count': len(evidence_rows), 'fdes': evidence_rows,
        'smallest': {'start': smallest['start'], 'end': smallest['end'],
                     'body_size': smallest['body_size'], 'body_sha256': smallest['body_sha256'],
                     'instruction_count': smallest['instruction_count'], 'prologue_hex': prologue.hex()},
        'limitations': ['FDE extents are unwind descriptions, not validated function boundaries.',
                        'No behavior, source name, component ownership, or whole-module denominator is claimed.',
                        'The target was read as data and never executed or copied.'],
    }
    frames = '\n'.join(['# Raw .eh_frame FDE records for starts in band 3c'] + raw_frame_lines) + '\n'
    window = ('smallest_fde=%s..%s\nprologue_hex=%s\nobjdump_output:\n%s' %
              (smallest['start'], smallest['end'], prologue.hex(), window_output))
    tools = {'python': sys.version.split()[0], 'objdump_version': version_line,
             'objdump_invocation': 'objdump -d --start-address=<FDE start> --stop-address=<FDE end>',
             'parser': 'tools/elf_index.py + tools/fde_extents.py'}
    return evidence, frames, window, tools


def manifest_entries(packet):
    _exact_path_or_text(packet, "packet")
    names = sorted(path.name for path in packet.iterdir() if path.is_file() and path.name != 'MANIFEST.sha256')
    return {name: file_sha256(packet / name) for name in names}


def write_packet(packet, evidence, frames, window, tools):
    _exact_path_or_text(packet, "packet")
    _exact_dict(evidence, "evidence")
    _exact_str(frames, "frames")
    _exact_str(window, "window")
    _exact_dict(tools, "tools")
    packet.mkdir(parents=True, exist_ok=True)
    (packet / 'evidence.json').write_text(json.dumps(evidence, indent=2) + '\n', encoding='utf-8')
    (packet / 'frames.txt').write_text(frames, encoding='utf-8')
    (packet / 'window.txt').write_text(window, encoding='utf-8')
    (packet / 'tools.json').write_text(json.dumps(tools, indent=2) + '\n', encoding='utf-8')
    entries = manifest_entries(packet)
    (packet / 'MANIFEST.sha256').write_text(''.join('%s  %s\n' % (value, name)
                                                     for name, value in entries.items()), encoding='utf-8')


def verify_window(packet, evidence):
    _exact_path_or_text(packet, "packet")
    _exact_dict(evidence, "evidence")
    text = (packet / 'window.txt').read_text(encoding='utf-8')
    if 'smallest_fde=%s..%s\n' % (evidence['smallest']['start'], evidence['smallest']['end']) not in text:
        raise AssertionError('window FDE does not match evidence')
    if 'prologue_hex=%s\n' % evidence['smallest']['prologue_hex'] not in text:
        raise AssertionError('window prologue does not match evidence')
    if 'objdump_output:\n' not in text:
        raise AssertionError('missing saved objdump output')
    output = text.split('objdump_output:\n', 1)[1]
    start = int(evidence['smallest']['start'], 16)
    expected = bytes.fromhex(evidence['smallest']['prologue_hex'])
    cursor = start
    actual = bytearray()
    saw_instruction = False
    for address, raw, has_instruction in objdump_rows(output):
        if not actual and address != start:
            continue
        if address != cursor:
            break
        actual.extend(raw)
        cursor += len(raw)
        saw_instruction |= has_instruction
        if len(actual) >= len(expected):
            break
    if bytes(actual[:len(expected)]) != expected or not saw_instruction:
        raise AssertionError('saved objdump prologue does not match target bytes')


def verify_manifest(packet):
    _exact_path_or_text(packet, "packet")
    listed = {}
    for line in (packet / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines():
        digest, separator, name = line.partition('  ')
        if not separator or not re.fullmatch(r'[0-9a-f]{64}', digest) or not name:
            raise AssertionError('malformed manifest line: %r' % line)
        if name in listed:
            raise AssertionError('duplicate manifest path: %s' % name)
        listed[name] = digest
    present = sorted(path.name for path in packet.iterdir() if path.is_file() and path.name != 'MANIFEST.sha256')
    if present != sorted(listed):
        raise AssertionError('manifest file set differs from packet')
    for name, digest in listed.items():
        actual = file_sha256(packet / name)
        if actual != digest:
            raise AssertionError('manifest mismatch: %s' % name)


def verify(packet=None, target=None):
    if packet is not None:
        _exact_path_or_text(packet, "packet")
    if target is not None:
        _exact_path_or_text(target, "target")
    _exact_tables()
    packet = Path(packet) if packet else PACKET
    target = Path(target) if target else TARGET
    evidence, frames, _, _ = derive(target)
    if json.loads((packet / 'evidence.json').read_text(encoding='utf-8')) != evidence:
        raise AssertionError('saved evidence differs from target-derived records')
    if (packet / 'frames.txt').read_text(encoding='utf-8') != frames:
        raise AssertionError('saved raw FDE records differ from target')
    tools = json.loads((packet / 'tools.json').read_text(encoding='utf-8'))
    if not tools.get('objdump_version') or tools.get('parser') != 'tools/elf_index.py + tools/fde_extents.py':
        raise AssertionError('missing or invalid analysis tool identity')
    verify_window(packet, evidence)
    verify_manifest(packet)
    return evidence


def main():
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', default=str(TARGET))
    parser.add_argument('--packet', default=str(PACKET))
    parser.add_argument('--write', action='store_true', help='derive and write the packet')
    args = parser.parse_args()
    if args.write:
        evidence, frames, window, tools = derive(args.target)
        write_packet(Path(args.packet), evidence, frames, window, tools)
        print('wrote fdes=%d band=%s..%s smallest=%s..%s' %
              (evidence['fde_count'], hex(BAND_START), hex(BAND_END),
               evidence['smallest']['start'], evidence['smallest']['end']))
    else:
        evidence = verify(args.packet, args.target)
        print('verified fdes=%d band=%s..%s smallest=%s..%s' %
              (evidence['fde_count'], hex(BAND_START), hex(BAND_END),
               evidence['smallest']['start'], evidence['smallest']['end']))


if __name__ == '__main__':
    main()
