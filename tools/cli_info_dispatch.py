#!/usr/bin/env python3
'''RE-012: node #115 CLI info literal and the FDE of its only referrer.

Reads artifacts/node/115/hl-node in place. The target is never executed,
copied or relocated. From the pinned bytes alone this checker re-derives:

  1. the NUL-terminated ASCII literal info in .rodata at VA 0x4312f2;
  2. every direct RIP-relative reference to that VA in .text over the
     documented 32-prefix LEA/MOV/CALL/JMP opcode set: exactly one, at VA
     0x63d4d18 with bytes 48 8d 35 d3 c5 05 fa 48 89 df c7 84 24. The first
     seven bytes are lea rsi,[rip+0xfa05c5d3], so the instruction resolves to
     the literal address;
  3. the .eh_frame FDE that contains that instruction. Its half-open extent is
     start plus the encoded range from the FDE record itself, never the next
     unwind-table start: [0x63d4bbe, 0x63d5428).

Every value recorded in
research/work-items/RE-012-node115-cli-info-literal/evidence.json must equal
the re-derived value, and the corruption controls require the comparator to
reject an altered byte string, FDE start, FDE end, literal address, reference
count, in-FDE offset and token. The target SHA-256 is verified before analysis
and again afterwards.

Nothing here is inferred from symbol names, comments or upstream sources, and
no behaviour of the captured code is executed or claimed.
'''

import hashlib
import json
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
PACKET = ROOT / 'research' / 'work-items' / 'RE-012-node115-cli-info-literal'
EVIDENCE = PACKET / 'evidence.json'

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

TOKEN = b'info'
TOKEN_VA = 0x4312F2
REFERENCE_VA = 0x63D4D18
REFERENCE_BYTES = bytes.fromhex('488d35d3c505fa4889dfc78424')
INSTRUCTION_LENGTH = 7
FDE_START = 0x63D4BBE
FDE_END = 0x63D5428

METADATA = {
    'task': 'RE-012',
    'component': 'node-runtime',
    'question': 'Which node #115 .text instruction references the CLI literal info at 0x4312f2, and what is the authenticated FDE extent of that instruction?',
    'claim_status': 'observation',
    'target_path': 'artifacts/node/115/hl-node',
}

PREFIXES = (
    b'\x48\x8d\x05', b'\x48\x8d\x0d', b'\x48\x8d\x15', b'\x48\x8d\x1d',
    b'\x48\x8d\x25', b'\x48\x8d\x2d', b'\x48\x8d\x35', b'\x48\x8d\x3d',
    b'\x4c\x8d\x05', b'\x4c\x8d\x0d', b'\x4c\x8d\x15', b'\x4c\x8d\x1d',
    b'\x4c\x8d\x25', b'\x4c\x8d\x2d', b'\x4c\x8d\x35', b'\x4c\x8d\x3d',
    b'\x48\x8b\x05', b'\x48\x8b\x0d', b'\x48\x8b\x15', b'\x48\x8b\x1d',
    b'\x48\x8b\x25', b'\x48\x8b\x2d', b'\x48\x8b\x35', b'\x48\x8b\x3d',
    b'\x4c\x8b\x05', b'\x4c\x8b\x0d', b'\x4c\x8b\x15', b'\x4c\x8b\x1d',
    b'\xff\x15', b'\xff\x25',
)

POINTER_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
REQUIRED_SECTIONS = ('.text', '.rodata', '.eh_frame')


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
    _exact_path(EVIDENCE, "evidence")
    _exact_int(FDE_END, "fde end", 1 << 512, -(1 << 512))
    _exact_int(FDE_START, "fde start", 1 << 512, -(1 << 512))
    _exact_int(INSTRUCTION_LENGTH, "instruction length", 1 << 512, -(1 << 512))
    _exact_dict(METADATA, "metadata")
    _exact_pinned(METADATA, "metadata")
    _exact_path(PACKET, "packet")
    _exact_dict(POINTER_SIZE, "pointer size")
    _exact_pinned(POINTER_SIZE, "pointer size")
    _exact_tuple(PREFIXES, "prefixes")
    _exact_pinned(PREFIXES, "prefixes")
    _exact_bytes(REFERENCE_BYTES, "reference bytes")
    _exact_int(REFERENCE_VA, "reference va", 1 << 512, -(1 << 512))
    _exact_tuple(REQUIRED_SECTIONS, "required sections")
    _exact_pinned(REQUIRED_SECTIONS, "required sections")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_bytes(TOKEN, "token")
    _exact_int(TOKEN_VA, "token va", 1 << 512, -(1 << 512))

def sha256_file(path):
    _exact_path(path, "path")
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def require_digest(digest, stage):
    _exact_str(digest, "digest")
    _exact_str(stage, "stage")
    if digest != TARGET_SHA256:
        raise AssertionError('%s target digest is %s, pinned %s' % (stage, digest, TARGET_SHA256))
    return digest


def parse_sections(data):
    _exact_image_data(data, "data")
    if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise AssertionError('target is not a little-endian ELF64 file')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize = struct.unpack_from('<H', data, 0x3A)[0]
    shnum = struct.unpack_from('<H', data, 0x3C)[0]
    shstrndx = struct.unpack_from('<H', data, 0x3E)[0]
    if shentsize < 64 or shnum == 0 or shstrndx >= shnum:
        raise AssertionError('implausible section table header')
    if shoff + shnum * shentsize > len(data):
        raise AssertionError('section table overruns the file')
    raw = []
    for index in range(shnum):
        entry = shoff + index * shentsize
        name_off, sh_type = struct.unpack_from('<II', data, entry)
        flags, addr, offset, size = struct.unpack_from('<QQQQ', data, entry + 8)
        raw.append((name_off, sh_type, flags, addr, offset, size))
    string_off = raw[shstrndx][4]
    string_size = raw[shstrndx][5]
    strings = data[string_off:string_off + string_size]
    sections = {}
    for name_off, sh_type, flags, addr, offset, size in raw:
        nul = strings.find(b'\x00', name_off)
        if nul < 0:
            raise AssertionError('section name is not NUL-terminated')
        name = strings[name_off:nul].decode('utf-8', 'replace')
        section = {'type': sh_type, 'flags': flags, 'addr': addr, 'offset': offset, 'size': size}
        if name in REQUIRED_SECTIONS and name in sections:
            raise AssertionError('duplicate required section name %s' % name)
        sections.setdefault(name, section)
    return sections


def allocated_section(sections, name):
    _exact_dict(sections, "sections")
    _exact_str(name, "name")
    section = sections.get(name)
    if section is None:
        raise AssertionError('target has no %s section' % name)
    if section['addr'] == 0 or section['size'] == 0:
        raise AssertionError('%s has an empty address range' % name)
    return section


def section_offset(sections, va):
    _exact_dict(sections, "sections")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    for section in sections.values():
        if not section['flags'] & 0x2:
            continue
        if section['size'] == 0:
            continue
        if section['addr'] <= va < section['addr'] + section['size']:
            return section['offset'] + (va - section['addr'])
    raise AssertionError('VA 0x%x is outside every allocated section' % va)


def count_literals(data, section, token):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    if type(token) not in (bytes, bytearray, memoryview):
        raise ValueError("token must be an exact byte buffer")
    start = section['offset']
    end = start + section['size']
    count = 0
    position = data.find(token, start, end)
    while position >= 0:
        after = data[position + len(token)] if position + len(token) < len(data) else 0
        before = data[position - 1] if position > start else 0
        if after == 0 and not 0x20 <= before <= 0x7E:
            count += 1
        position = data.find(token, position + 1, end)
    return count


def scan_references(text, text_va, wanted):
    if type(text) not in (bytes, bytearray, memoryview):
        raise ValueError("text must be an exact byte buffer")
    _exact_int(text_va, "text_va", 1 << 512, -(1 << 512))
    _exact_int(wanted, "wanted", 1 << 512, -(1 << 512))
    hits = set()
    for prefix in PREFIXES:
        position = text.find(prefix)
        while position >= 0:
            field = position + len(prefix)
            if field + 4 <= len(text):
                displacement = struct.unpack_from('<i', text, field)[0]
                if text_va + field + 4 + displacement == wanted:
                    hits.add(text_va + position)
            position = text.find(prefix, position + 1)
    return sorted(hits)


def read_uleb(data, pos, end):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while pos < end:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    raise AssertionError('truncated ULEB128 at 0x%x' % pos)


def read_sleb(data, pos, end):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    value = 0
    shift = 0
    while pos < end:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if byte & 0x40:
                value -= 1 << shift
            return value, pos
    raise AssertionError('truncated SLEB128 at 0x%x' % pos)


def decode_address(data, pos, end, encoding, section_va, base):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    fmt = encoding & 0x0F
    if encoding & 0x80:
        raise AssertionError('indirect pointer encoding 0x%02x is not supported' % encoding)
    application = encoding & 0x70
    if application not in (0x00, 0x10):
        raise AssertionError('pointer application 0x%02x is not supported' % encoding)
    if fmt not in POINTER_SIZE:
        raise AssertionError('pointer format 0x%02x is not supported' % fmt)
    size = POINTER_SIZE[fmt]
    if pos + size > end:
        raise AssertionError('encoded pointer at 0x%x overruns its record' % pos)
    raw = data[pos:pos + size]
    if fmt in (0x0A, 0x0B):
        value = struct.unpack('<h' if size == 2 else '<i', raw)[0]
    elif fmt == 0x0C:
        value = struct.unpack('<q', raw)[0]
    elif size == 8:
        value = struct.unpack('<Q', raw)[0]
    elif size == 4:
        value = struct.unpack('<I', raw)[0]
    else:
        value = struct.unpack('<H', raw)[0]
    if encoding & 0x10:
        value += section_va + (pos - base)
    return value, pos + size


def decode_range(data, pos, end, encoding):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(encoding, "encoding", 1 << 512, -(1 << 512))
    fmt = encoding & 0x0F
    if fmt not in POINTER_SIZE:
        raise AssertionError('range format 0x%02x is not supported' % fmt)
    size = POINTER_SIZE[fmt]
    if pos + size > end:
        raise AssertionError('encoded range at 0x%x overruns its record' % pos)
    raw = data[pos:pos + size]
    if fmt in (0x0A, 0x0B):
        value = struct.unpack('<h' if size == 2 else '<i', raw)[0]
    elif fmt == 0x0C:
        value = struct.unpack('<q', raw)[0]
    elif size == 8:
        value = struct.unpack('<Q', raw)[0]
    elif size == 4:
        value = struct.unpack('<I', raw)[0]
    else:
        value = struct.unpack('<H', raw)[0]
    if value <= 0:
        raise AssertionError('non-positive FDE range at 0x%x' % pos)
    return value, pos + size


def parse_cie(data, pos, end, section_va, base):
    _exact_image_data(data, "data")
    _exact_int(pos, "pos", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    _exact_int(section_va, "section_va", 1 << 512, -(1 << 512))
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    if pos >= end:
        raise AssertionError('empty CIE record')
    version = data[pos]
    pos += 1
    nul = data.find(b'\x00', pos, end)
    if nul < 0:
        raise AssertionError('CIE augmentation string is not NUL-terminated')
    augmentation = data[pos:nul].decode('ascii', 'replace')
    pos = nul + 1
    if version >= 4:
        pos += 2
    _, pos = read_uleb(data, pos, end)
    _, pos = read_sleb(data, pos, end)
    if version == 1:
        pos += 1
    else:
        _, pos = read_uleb(data, pos, end)
    encoding = 0x00
    has_length = augmentation.startswith('z')
    if has_length:
        length, pos = read_uleb(data, pos, end)
        aug_end = pos + length
        if aug_end > end:
            raise AssertionError('CIE augmentation data overruns its record')
        for char in augmentation[1:]:
            if char == 'R':
                encoding = data[pos]
                pos += 1
            elif char == 'L':
                pos += 1
            elif char == 'P':
                pointer = data[pos]
                pos += 1 + POINTER_SIZE.get(pointer & 0x0F, 0)
            elif char in 'SBG':
                continue
            else:
                break
        pos = aug_end
    if pos > end:
        raise AssertionError('CIE record overruns')
    return {'encoding': encoding, 'has_length': has_length}


def parse_fdes(data, section):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    base = section['offset']
    section_va = section['addr']
    limit = base + section['size']
    cies = {}
    extents = []
    pos = base
    while pos + 4 <= limit:
        record = pos
        length = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if length == 0:
            break
        if length == 0xFFFFFFFF:
            length = struct.unpack_from('<Q', data, pos)[0]
            pos += 8
        record_end = pos + length
        if record_end > limit or record_end <= pos:
            raise AssertionError('FDE record at 0x%x overruns .eh_frame' % record)
        cie_pointer = struct.unpack_from('<I', data, pos)[0]
        field = pos
        pos += 4
        if cie_pointer == 0:
            cies[record] = parse_cie(data, pos, record_end, section_va, base)
        else:
            cie_offset = field - cie_pointer
            cie = cies.get(cie_offset)
            if cie is None:
                raise AssertionError('FDE at 0x%x refers to unknown CIE 0x%x' % (record, cie_offset))
            start, pos = decode_address(data, pos, record_end, cie['encoding'], section_va, base)
            span, pos = decode_range(data, pos, record_end, cie['encoding'])
            if cie['has_length']:
                _, pos = read_uleb(data, pos, record_end)
            extents.append((start, start + span))
        pos = record_end
    return extents


def compare(recorded, expected):
    _exact_dict(recorded, "recorded")
    _exact_dict(expected, "expected")
    if not isinstance(recorded, dict):
        raise AssertionError('evidence.json must hold a JSON object')
    if set(recorded) != set(expected):
        missing = sorted(set(expected) - set(recorded))
        extra = sorted(set(recorded) - set(expected))
        raise AssertionError('evidence schema mismatch; missing %s; unrecorded %s' % (missing, extra))
    for key in sorted(expected):
        if recorded[key] != expected[key]:
            raise AssertionError('evidence field %s is %r, target bytes give %r' % (key, recorded[key], expected[key]))


def corruption_controls(expected):
    _exact_dict(expected, "expected")
    _exact_tables()
    compare(expected, expected)
    mutants = [
        ('reference_bytes_hex', '488d35d3c505fa4889dfc78425'),
        ('fde_start', '0x63d4bbd'),
        ('fde_end', '0x63d5429'),
        ('token', 'infp'),
        ('token_va', '0x4312f3'),
        ('direct_reference_count', 2),
        ('reference_offset_in_fde', 347),
    ]
    for key, value in mutants:
        mutated = dict(expected)
        mutated[key] = value
        if mutated == expected:
            raise AssertionError('control %s does not change the record' % key)
        try:
            compare(mutated, expected)
        except AssertionError:
            continue
        raise AssertionError('comparator accepted an altered %s' % key)
    try:
        require_digest('0' * 64, 'control')
    except AssertionError:
        return
    raise AssertionError('digest guard accepted a wrong digest')


def main():
    _exact_tables()
    if not TARGET.is_file():
        raise AssertionError('missing pinned target: %s' % TARGET)
    before = require_digest(sha256_file(TARGET), 'pre-analysis')
    if not EVIDENCE.is_file():
        raise AssertionError('missing packet evidence: %s' % EVIDENCE)
    data = TARGET.read_bytes()
    require_digest(hashlib.sha256(data).hexdigest(), 'in-memory')

    sections = parse_sections(data)
    rodata = allocated_section(sections, '.rodata')
    text_section = allocated_section(sections, '.text')
    eh_frame = allocated_section(sections, '.eh_frame')

    token_offset = section_offset(sections, TOKEN_VA)
    if data[token_offset:token_offset + len(TOKEN)] != TOKEN:
        raise AssertionError('VA 0x%x does not hold %r' % (TOKEN_VA, TOKEN))
    if data[token_offset + len(TOKEN)] != 0:
        raise AssertionError('literal at 0x%x is not NUL-terminated' % TOKEN_VA)
    occurrences = count_literals(data, rodata, TOKEN)
    if occurrences != 1:
        raise AssertionError('expected one NUL-terminated info literal in .rodata, found %d' % occurrences)

    text_va = text_section['addr']
    text = data[text_section['offset']:text_section['offset'] + text_section['size']]
    references = scan_references(text, text_va, TOKEN_VA)
    if len(references) != 1:
        raise AssertionError('expected one direct reference to 0x%x, found %d' % (TOKEN_VA, len(references)))
    if references[0] != REFERENCE_VA:
        raise AssertionError('direct reference is at 0x%x, pinned 0x%x' % (references[0], REFERENCE_VA))
    reference_offset = text_section['offset'] + (REFERENCE_VA - text_va)
    observed = data[reference_offset:reference_offset + len(REFERENCE_BYTES)]
    if observed != REFERENCE_BYTES:
        raise AssertionError('reference bytes are %s, pinned %s' % (observed.hex(), REFERENCE_BYTES.hex()))
    displacement = struct.unpack_from('<i', data, reference_offset + 3)[0]
    target_va = REFERENCE_VA + INSTRUCTION_LENGTH + displacement
    if target_va != TOKEN_VA:
        raise AssertionError('instruction at 0x%x resolves to 0x%x, not 0x%x' % (REFERENCE_VA, target_va, TOKEN_VA))
    if REFERENCE_VA + INSTRUCTION_LENGTH > text_va + text_section['size']:
        raise AssertionError('reference instruction overruns .text')

    extents = parse_fdes(data, eh_frame)
    if len(extents) < 100000:
        raise AssertionError('implausible FDE count from .eh_frame: %d' % len(extents))
    containing = [item for item in extents if item[0] <= REFERENCE_VA < item[1]]
    if len(containing) != 1:
        raise AssertionError('expected exactly one FDE containing 0x%x, found %d' % (REFERENCE_VA, len(containing)))
    fde_start, fde_end = containing[0]
    if (fde_start, fde_end) != (FDE_START, FDE_END):
        raise AssertionError('FDE extent is [0x%x, 0x%x), pinned [0x%x, 0x%x)' % (fde_start, fde_end, FDE_START, FDE_END))

    after = require_digest(sha256_file(TARGET), 'post-analysis')
    if after != before:
        raise AssertionError('target digest changed during analysis')

    derived = {
        'target_sha256': before,
        'target_size_bytes': len(data),
        'token': TOKEN.decode('ascii'),
        'token_va': '0x%x' % TOKEN_VA,
        'token_section': '.rodata',
        'token_nul_terminated': True,
        'token_occurrences_in_rodata': occurrences,
        'reference_va': '0x%x' % REFERENCE_VA,
        'reference_bytes_hex': observed.hex(),
        'reference_instruction_length': INSTRUCTION_LENGTH,
        'reference_displacement': displacement,
        'reference_target_va': '0x%x' % target_va,
        'direct_reference_count': len(references),
        'fde_start': '0x%x' % fde_start,
        'fde_end': '0x%x' % fde_end,
        'fde_size_bytes': fde_end - fde_start,
        'reference_offset_in_fde': REFERENCE_VA - fde_start,
        'fde_containing_count': len(containing),
        'fde_count': len(extents),
        'captured_code_executed': False,
    }
    expected = dict(METADATA)
    expected.update(derived)

    recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
    compare(recorded, expected)
    corruption_controls(expected)

    print(json.dumps({'derived': derived, 'packet': str(EVIDENCE.relative_to(ROOT))}, indent=2, sort_keys=True))
    print('OK: node #115 CLI literal info -> reference 0x%x -> FDE [0x%x, 0x%x)' % (REFERENCE_VA, fde_start, fde_end))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
