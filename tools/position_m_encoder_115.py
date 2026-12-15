#!/usr/bin/env python3
"""Node #115 position field M: the value encoder writes the u32 as decimal text.

Open PR #6456 left one limit: it did not read the value encoder 0x4648d30
that the position writer 0x448ae20 calls for M. This tool checks that
encoder with fixed bytes only:

1. The writer M site (0x448affb) passes rcx = position + 0x38 (M), the
   1-byte key `M` and length 1, and calls 0x4648d30.
2. 0x4648d30 calls the entry-start writer 0x4713ba0 (it writes "\\n" for
   the first entry and ",\\n" for later ones), then writes ": " (0x203a),
   loads the 4-byte value (`mov edi,[rbx]`, rbx = rcx), calls 0x46ef430,
   copies the result through the GOT slot 0x64df508 (memcpy) and returns 0.
3. 0x46ef430 is a decimal u32 formatter. It fills a 10-byte buffer from the
   end: four digits per pass by division by 10000 (0xd1b71759, shift 45)
   while the value is above 99999999, two digits per step from the digit
   table 0x7d9d8e ("00".."99"), a last single digit with `or cl,0x30`. It
   returns the start and the length 10 - start.

So M is written as its full decimal text; no digit is dropped and the value
is not changed. The output is text (",\\n" and ": " separators), while the
position decoder 0x1bb6b90 (#6453, #6456) reads MessagePack markers. The
writer and that decoder do not share one encoding.

The tool only compares fixed bytes at fixed addresses, call targets,
relocations, a dynamic symbol name and table bytes. The captured binary is
not executed. objdump and readelf are not started. Addresses are ELF
virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-position-m-encoder-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

WRITER_SITE = 0x448affb
ENCODER = 0x4648d30
ENTRY_START = 0x4713ba0
FORMATTER = 0x46ef430
DIGITS = 0x7d9d8e
MEMCPY_SLOT = 0x64df508

PINS = {   # address -> (bytes, meaning)
    0x448affb: ('488d4b38488d35bb6334fc488d7c2410ba01000000e81bdd1b004885c0',
                'writer: rcx = +0x38 (M), key M, length 1, call 0x4648d30, test result'),
    0x4648d3b: ('4889cb4989fee85aae0c00',
                'encoder: keep value pointer in rbx; call entry start 0x4713ba0'),
    0x4648d64: ('498b460866c704303a204883c602498976108b3b498b1c244889e6e8ac660a00',
                'encoder: append ": "; edi = u32 at [rbx]; call formatter 0x46ef430'),
    0x4648d9b: ('488b7b084c01ff4889c64c89f2ff155a67e9014d01f74c897b1041c64424200131c0',
                'encoder: copy digits via slot 0x64df508; mark entry written; return 0'),
    0x4713bd3: ('4d8b6c24104d392c240f847c010000498b44240842c604280a49ffc5eb26',
                'entry start: first entry appends "\\n"'),
    0x4713c07: ('498b4424086642c704282c0a4983c502',
                'entry start: later entry appends ",\\n"'),
    0x46ef431: ('b80a00000081ff102700000f82aa000000b90a000000ba5917b7d1',
                'formatter: start index 10; below 10000 skips the 4-digit loop; magic 1/10000'),
    0x46ef46d: ('4189f94c0fafca49c1e92d4569d910270000',
                'formatter: q = value / 10000 (mul 0xd1b71759, shr 45)'),
    0x46ef4c6: ('81ffffe0f5054489cf778f',
                'formatter: repeat while value > 99999999'),
    0x46ef4e4: ('80c930880c06',
                'formatter: last single digit = value | 0x30'),
    0x46ef541: ('4883f80a7710ba0a0000004829c24801c64889f05bc3',
                'formatter: return start pointer and length 10 - start'),
}

# lea site -> table address used by the formatter
DIGIT_LOADS = (0x46ef44c, 0x46ef515, 0x46ef532)

# call / jmp site -> (opcode bytes, instruction length, target)
JUMPS = {0x448b010: ('e8', 5, ENCODER), 0x4648d41: ('e8', 5, ENTRY_START),
         0x4648d7f: ('e8', 5, FORMATTER)}

KEY_LEA = (0x448afff, 0x7d13c1, b'M')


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
    _exact_int(DIGITS, "digits", 1 << 64, -(1 << 63))
    _exact_tuple(DIGIT_LOADS, "digit loads")
    _exact_pinned(DIGIT_LOADS, "digit loads")
    _exact_int(ENCODER, "encoder", 1 << 64, -(1 << 63))
    _exact_int(ENTRY_START, "entry start", 1 << 64, -(1 << 63))
    _exact_int(FORMATTER, "formatter", 1 << 64, -(1 << 63))
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_tuple(KEY_LEA, "key lea")
    _exact_pinned(KEY_LEA, "key lea")
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(WRITER_SITE, "writer site", 1 << 64, -(1 << 63))

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rel_target(data, va, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    width = 1 if length == 2 else 4
    fmt = '<b' if width == 1 else '<i'
    return va + length + struct.unpack(fmt, read_va(data, va + length - width, width))[0]


def pin_check(data):
    _exact_data(data)
    _exact_tables()
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def jumps(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (op, length, target) in JUMPS.items():
        if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
            raise ValueError(f'call at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def key(data):
    _exact_data(data)
    _exact_tables()
    site, addr, text = KEY_LEA
    if read_va(data, site, 3) != b'\x48\x8d\x35' or rel_target(data, site, 7) != addr:
        raise ValueError(f'key load at {site:#x} is not {addr:#x}')
    if read_va(data, addr, len(text)) != text:
        raise ValueError(f'key at {addr:#x} is not {text!r}')
    if read_va(data, 0x448b00b, 5) != b'\xba\x01\x00\x00\x00':
        raise ValueError('key length is not 1')
    return {'site': hex(site), 'address': hex(addr), 'text': text.decode(), 'length': 1}


def separators(data):
    _exact_data(data)
    _exact_tables()
    # mov word [rax+rsi],0x203a -> bytes 3a 20 = ": "
    if read_va(data, 0x4648d6c, 2) != b': ':
        raise ValueError('encoder no longer appends ": "')
    if read_va(data, 0x4713beb, 1) != b'\n':
        raise ValueError('first entry no longer starts with "\\n"')
    if read_va(data, 0x4713c11, 2) != b',\n':
        raise ValueError('later entry no longer starts with ",\\n"')
    return {'after_key': ': ', 'first_entry': '\\n', 'later_entry': ',\\n'}


def digit_table(data):
    _exact_data(data)
    _exact_tables()
    want = b''.join(f'{i:02d}'.encode() for i in range(100))
    if read_va(data, DIGITS, len(want)) != want:
        raise ValueError(f'digit table at {DIGITS:#x} is not "00".."99"')
    for site in DIGIT_LOADS:
        if read_va(data, site + 1, 1) != b'\x8d' or rel_target(data, site, 7) != DIGITS:
            raise ValueError(f'lea at {site:#x} is not the digit table')
    return {'address': hex(DIGITS), 'entries': 100, 'loads': [hex(s) for s in DIGIT_LOADS]}


def formatter(data):
    _exact_data(data)
    _exact_tables()
    if read_va(data, 0x46ef432, 4) != struct.pack('<I', 10):
        raise ValueError('formatter buffer is not 10 bytes')
    if read_va(data, 0x46ef448, 4) != struct.pack('<I', 0xd1b71759) or read_va(data, 0x46ef477, 1) != b'\x2d':
        raise ValueError('formatter division by 10000 changed')
    if read_va(data, 0x46ef4c8, 4) != struct.pack('<I', 99999999):
        raise ValueError('formatter loop bound changed')
    if read_va(data, 0x46ef4e6, 1) != b'\x30':
        raise ValueError('formatter single digit is not ASCII')
    if read_va(data, 0x4648d76, 2) != b'\x8b\x3b':
        raise ValueError('encoder does not pass a 4-byte value')
    return {'function': hex(FORMATTER), 'input': 'u32 (edi)', 'buffer': 10, 'output': 'decimal ASCII digits',
            'max_digits': 10, 'digit_table': digit_table(data)}


def memcpy_slot(data):
    _exact_data(data)
    _exact_tables()
    call = read_va(data, 0x4648da8, 6)
    if call[:2] != b'\xff\x15' or 0x4648da8 + 6 + struct.unpack('<i', call[2:])[0] != MEMCPY_SLOT:
        raise ValueError('encoder copy does not call slot 0x64df508')
    secs = {s['name']: s for s in sections(data)}
    dynsym, dynstr = secs['.dynsym'], secs['.dynstr']
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        for va, info, _ in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if va != MEMCPY_SLOT:
                continue
            if info & 0xffffffff != 6:
                raise ValueError('slot 0x64df508 is not a GLOB_DAT relocation')
            name_off = struct.unpack_from('<I', data, dynsym['offset'] + 24 * (info >> 32))[0]
            start = dynstr['offset'] + name_off
            name = data[start:data.index(b'\0', start)].decode()
            if name != 'memcpy':
                raise ValueError(f'slot 0x64df508 is bound to {name}, not memcpy')
            return {'slot': hex(MEMCPY_SLOT), 'symbol': name}
    raise ValueError('no relocation for slot 0x64df508')


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'writer_m_site': {'site': hex(WRITER_SITE), 'value': '+0x38', 'key': key(data)},
        'encoder': {'function': hex(ENCODER), 'entry_start': hex(ENTRY_START),
                    'separators': separators(data), 'copy': memcpy_slot(data)},
        'formatter': formatter(data),
        'calls': jumps(data),
        'result': {
            'm_text': 'full unsigned decimal of the 4-byte M, after "M" and ": "',
            'value_changed': False,
            'encoding': 'text; the position decoder 0x1bb6b90 reads MessagePack (#6453)',
        },
        'links': {'closes_limit_of': '#6456', 'writer': '#6224 (0x448ae20)'},
        'pins': len(PINS),
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_result(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    result = bind(binary.read_bytes())
    output.mkdir(parents=True, exist_ok=True)
    (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"pins={result['pins']} formatter={result['formatter']['function']} "
          f"copy={result['encoder']['copy']['symbol']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
