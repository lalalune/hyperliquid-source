#!/usr/bin/env python3
"""Bind how node #115 writes the per-user value D field (stage 113).

Open PR #6223 found that the per-user value writer 0x3beac00 writes D (+0x28)
through 0x464d090. Open PR #6319 found that the D decoder 0x18d4f40 reads a
date-keyed map of {a, c}: entry 0x18 bytes, key dword at +0x0, a at +0x8,
c at +0x10, a small form (cap, ptr, 0, len) and a large form tagged
0x8000000000000000. This tool binds, from the bytes, the writer side:

1. 0x464d090 picks the form: a first word of i64::MIN (neg overflows) is the
   large form (root +0x8, height +0x10, length +0x18); any other value is the
   small form (cap +0x0, ptr +0x8, head +0x10, length +0x18) iterated as two
   slices of 0x18-byte entries (iterator tag 2);
2. 0x45fa240 writes D as a JSON list of [key, value] pairs: '[' then, for each
   entry, '[', the key (0x46f3a10), ',\\n', the value (0x3674da0), ']'. In the
   small form the key is entry+0x0 and the value entry+0x8;
3. 0x46f3a10 writes the key as a quoted string through core::fmt::write with
   the closure 0x44dbf10, which jumps to the date slot 0x64e1158 (the same slot
   the l date-time Display 0x46dd720 calls);
4. 0x3674da0 writes the value as an object: a (value+0x0) then c (value+0x8),
   each through the u64 field writer 0x465f980 and each left out when 0; if
   both are 0 it writes '{}'.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-user-value-d-writer-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

D_SEQ = 0x464d090
PAIRS = 0x45fa240
KEY = 0x46f3a10
VALUE = 0x3674da0
FIELD = 0x465f980
U64_FORMAT = 0x46ef580
BTREE_NEXT = 0x37c4c80
KEY_CLOSURE = 0x44dbf10
DATE_SLOT = 0x64e1158
FMT_WRITE_SLOT = 0x64df6f0
L_DISPLAY_DATE_CALL = 0x46dd733

# Instruction bytes that frame the derived checks below.
PINS = {
    0x464d0da: '498b06',              # mov rax,[r14]             D first word
    0x464d0dd: '4889c1',              # mov rcx,rax
    0x464d0e0: '48f7d9',              # neg rcx                   overflows only for i64::MIN
    0x464d0e5: '498b4608',            # mov rax,[r14+0x8]         large: root
    0x464d0f7: '498b7618',            # mov rsi,[r14+0x18]        large: length
    0x464d0fb: '498b5610',            # mov rdx,[r14+0x10]        large: height
    0x464d109: '498b5618',            # mov rdx,[r14+0x18]        small: length
    0x464d112: '498b4e10',            # mov rcx,[r14+0x10]        small: head
    0x464d140: '498b5608',            # mov rdx,[r14+0x8]         small: ptr
    0x464d144: '488d0c49',            # lea rcx,[rcx+rcx*2]       0x18 entries
    0x464d148: '488d3cca',            # lea rdi,[rdx+rcx*8]
    0x45fa294: '48c1e803',            # shr rax,3                 /8 then *inv(3): /0x18
    0x45fa2e9: '498b4608',            # mov rax,[r14+0x8]
    0x45fa3a3: '4889442460',          # mov [rsp+0x60],rax        key pointer
    0x45fa3b0: '4889542458',          # mov [rsp+0x58],rdx        value pointer
    0x45fa540: '488b7c2460',          # mov rdi,[rsp+0x60]        key -> key writer
    0x45fa600: '488b7c2458',          # mov rdi,[rsp+0x58]        value -> value writer
    0x46f3a49: '488b4308',            # mov rax,[rbx+0x8]
    0x44dbf10: '488b07488b00488b38',  # closure: three loads, then jmp [slot]
    0x3674dbf: '4c8b2f',              # mov r13,[rdi]             a
    0x3674df2: '4c89f9',              # mov rcx,r15
    0x3674df5: '4c09e9',              # or rcx,r13                both zero -> '{}'
    0x3674e05: '4d85ed',              # test r13,r13              a == 0 -> skip a
    0x3674e1d: '4889d9',              # mov rcx,rbx               a value = value+0x0
    0x3674e32: '4d85ff',              # test r15,r15
    0x3674f39: '4d85ff',              # test r15,r15              c == 0 -> skip c
    0x3674f5a: '4889d9',              # mov rcx,rbx               c value = value+0x8
}
# direct calls: site -> target
CALLS = {
    0x464d19b: PAIRS,
    0x45fa395: BTREE_NEXT,
    0x45fa54d: KEY,
    0x45fa60d: VALUE,
    0x3674e20: FIELD,
    0x3674f5d: FIELD,
    0x465f9d0: U64_FORMAT,
}
# relative jumps: site -> (opcode bytes, target, meaning)
JUMPS = {
    0x464d0e3: ('71', 0x464d109, 'no overflow: small form'),
    0x3674df8: ('74', 0x3674e3d, 'a and c both 0: close the object'),
    0x3674e08: ('0f84', 0x3674f37, 'a == 0: go to the c test'),
    0x3674e35: ('0f85', 0x3674f42, 'after a, c != 0: write c'),
    0x3674f3c: ('0f84', 0x3674e65, 'c == 0: end'),
}
# (site, opcode prefix, instruction length, target)
RIP = (
    (0x3674e0e, b'\x48\x8d\x35', 7, 0x79d2d7),          # lea rsi, name a
    (0x3674f4b, b'\x48\x8d\x35', 7, 0x79d2d8),          # lea rsi, name c
    (0x46f3a79, b'\x48\x8d\x05', 7, KEY_CLOSURE),       # lea rax, key closure
    (0x46f3a9b, b'\xff\x15', 6, FMT_WRITE_SLOT),        # call [core::fmt::write]
    (0x44dbf19, b'\xff\x25', 6, DATE_SLOT),             # jmp [date Display]
    (L_DISPLAY_DATE_CALL, b'\xff\x15', 6, DATE_SLOT),   # l date-time uses the same slot
)
NAMES = {0x79d2d7: b'a', 0x79d2d8: b'c'}
# (site, opcode prefix, expected immediate or byte, meaning)
IMMEDIATES = (
    (0x464d15c, b'\x41\xb8', 4, 2, 'small form iterator tag (mov r8d,2)'),
    (0x45fa27d, b'\x48\x83\x7c\x24\x10', 1, 2, 'iterator tag compared with 2'),
    (0x45fa298, b'\x48\xb9', 8, 0xaaaaaaaaaaaaaaab, 'inverse of 3 (entry count = bytes / 0x18)'),
    (0x45fa375, b'\x48\x8d\x48', 1, 0x18, 'next entry = entry + 0x18'),
    (0x45fa37e, b'\x48\x8d\x50', 1, 0x08, 'value pointer = entry + 0x8'),
    (0x3674dc2, b'\x4c\x8b\x7f', 1, 0x08, 'c = value + 0x8 (mov r15,[rdi+8])'),
    (0x3674f47, b'\x48\x83\xc3', 1, 0x08, 'c field pointer = value + 0x8'),
    (0x3674e18, b'\xba', 4, 1, 'a name length 1'),
    (0x3674f55, b'\xba', 4, 1, 'c name length 1'),
)
# byte stores of JSON punctuation: (site, prefix, byte, meaning)
PUNCT = (
    (0x45fa2ed, b'\xc6\x04\x30', 0x5b, "outer '['"),
    (0x45fa4ca, b'\x42\xc6\x04\x38', 0x5b, "pair '['"),
    (0x45fa6d2, b'\x42\xc6\x04\x38', 0x5d, "pair ']'"),
    (0x46f3a4d, b'\xc6\x04\x30', 0x22, 'key opening quote'),
    (0x46f3ab5, b'\xc6\x04\x30', 0x22, 'key closing quote'),
    (0x3674de7, b'\xc6\x04\x01', 0x7b, "value '{'"),
    (0x3674e4e, b'\xc6\x04\x01', 0x7d, "empty value '}'"),
)
SEPARATOR = (0x45fa57d, b'\x66\x42\xc7\x04\x38', 0x0a2c)   # ',\n' between key and value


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
    _exact_int(BTREE_NEXT, "btree next", 1 << 512, -(1 << 512))
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(DATE_SLOT, "date slot", 1 << 512, -(1 << 512))
    _exact_int(D_SEQ, "d seq", 1 << 512, -(1 << 512))
    _exact_int(FIELD, "field", 1 << 512, -(1 << 512))
    _exact_int(FMT_WRITE_SLOT, "fmt write slot", 1 << 512, -(1 << 512))
    _exact_tuple(IMMEDIATES, "immediates")
    _exact_pinned(IMMEDIATES, "immediates")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY, "key", 1 << 512, -(1 << 512))
    _exact_int(KEY_CLOSURE, "key closure", 1 << 512, -(1 << 512))
    _exact_int(L_DISPLAY_DATE_CALL, "l display date call", 1 << 512, -(1 << 512))
    _exact_dict(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_path(PACKET, "packet")
    _exact_int(PAIRS, "pairs", 1 << 512, -(1 << 512))
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_tuple(PUNCT, "punct")
    _exact_pinned(PUNCT, "punct")
    _exact_str(RELATIVE, "relative")
    _exact_tuple(RIP, "rip")
    _exact_pinned(RIP, "rip")
    _exact_path(ROOT, "root")
    _exact_tuple(SEPARATOR, "separator")
    _exact_pinned(SEPARATOR, "separator")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(U64_FORMAT, "u64 format", 1 << 512, -(1 << 512))
    _exact_int(VALUE, "value", 1 << 512, -(1 << 512))

def read_va(data, va, size):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rel_target(data, va, prefix, length):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    if type(prefix) not in (bytes, bytearray, memoryview):
        raise ValueError("prefix must be an exact byte buffer")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    width = length - len(prefix)
    fmt = {1: '<b', 4: '<i'}[width]
    return va + length + struct.unpack_from(fmt, raw, len(prefix))[0]


def immediate(data, va, prefix, width):
    _exact_image_data(data, "data")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    if type(prefix) not in (bytes, bytearray, memoryview):
        raise ValueError("prefix must be an exact byte buffer")
    _exact_int(width, "width", 1 << 512, -(1 << 512))
    raw = read_va(data, va, len(prefix) + width)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return int.from_bytes(raw[len(prefix):], 'little')


def pin_check(data):
    _exact_image_data(data, "data")
    for va, expect in PINS.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')


def bind(data):
    _exact_image_data(data, "data")
    _exact_tables()
    pin_check(data)
    calls = {}
    for va, target in CALLS.items():
        if rel_target(data, va, b'\xe8', 5) != target:
            raise ValueError(f'call at {va:#x} changed')
        calls[hex(va)] = hex(target)
    jumps = {}
    for va, (op, target, meaning) in JUMPS.items():
        prefix = bytes.fromhex(op)
        length = len(prefix) + (1 if len(prefix) == 1 else 4)
        if rel_target(data, va, prefix, length) != target:
            raise ValueError(f'jump at {va:#x} changed')
        jumps[hex(va)] = {'target': hex(target), 'meaning': meaning}
    refs = {}
    for va, prefix, length, target in RIP:
        if rel_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
        refs[hex(va)] = hex(target)
    names = {}
    for va, name in NAMES.items():
        if read_va(data, va, 1) != name:
            raise ValueError(f'field name at {va:#x} changed')
        names[hex(va)] = name.decode()
    imms = {}
    for va, prefix, width, expect, meaning in IMMEDIATES:
        if immediate(data, va, prefix, width) != expect:
            raise ValueError(f'immediate at {va:#x} changed')
        imms[hex(va)] = {'value': hex(expect), 'meaning': meaning}
    punct = {}
    for va, prefix, byte, meaning in PUNCT:
        if immediate(data, va, prefix, 1) != byte:
            raise ValueError(f'punctuation at {va:#x} changed')
        punct[hex(va)] = {'byte': chr(byte), 'meaning': meaning}
    va, prefix, word = SEPARATOR
    if immediate(data, va, prefix, 2) != word:
        raise ValueError(f'separator at {va:#x} changed')
    punct[hex(va)] = {'byte': ',\\n', 'meaning': 'between key and value'}
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'task': 'RE-008',
        'component': 'abci',
        'd_writer': hex(D_SEQ),
        'forms': {
            'test': 'neg of the first word overflows only for 0x8000000000000000',
            'large': {'tag_word': '+0x0 == 0x8000000000000000', 'root': '+0x8',
                      'height': '+0x10', 'length': '+0x18', 'iterator': hex(BTREE_NEXT)},
            'small': {'cap': '+0x0', 'ptr': '+0x8', 'head': '+0x10', 'length': '+0x18',
                      'iterator_tag': 2, 'entry_size': '0x18'},
        },
        'pairs_writer': {
            'function': hex(PAIRS),
            'shape': '[ [key, value], ... ]',
            'key_pointer': 'entry + 0x0',
            'value_pointer': 'entry + 0x8',
            'key_writer': hex(KEY),
            'value_writer': hex(VALUE),
        },
        'key_writer': {
            'function': hex(KEY),
            'shape': 'quoted string through core::fmt::write',
            'closure': hex(KEY_CLOSURE),
            'date_slot': hex(DATE_SLOT),
            'same_slot_as_l_date': hex(L_DISPLAY_DATE_CALL),
        },
        'value_writer': {
            'function': hex(VALUE),
            'order': ['a', 'c'],
            'a': {'value_offset': '+0x0', 'entry_offset': '+0x8', 'skip': 'value == 0'},
            'c': {'value_offset': '+0x8', 'entry_offset': '+0x10', 'skip': 'value == 0'},
            'both_zero': '{}',
            'field_writer': hex(FIELD),
            'integer_format': hex(U64_FORMAT) + ' (unsigned, per #6223)',
        },
        'link_6319': {'decoder': '0x18d4f40', 'item_decoder': '0x1be12b0',
                      'entry_size': '0x18', 'key': '+0x0', 'a': '+0x8', 'c': '+0x10',
                      'missing_field_default': 0},
        'calls': calls,
        'jumps': jumps,
        'references': refs,
        'names': names,
        'immediates': imms,
        'punctuation': punct,
        'pins': len(PINS),
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path(binary, "binary")
    _exact_path_or_text(output, "output")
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
    if type(argv) is not list or any(type(_a) is not str for _a in argv):
        raise ValueError("argv must be an exact list of exact text")
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    result = generate(output=args.out)
    if args.check and (args.out / 'evidence.json').read_bytes() != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print(f"pins={result['pins']} calls={len(result['calls'])} jumps={len(result['jumps'])} "
          f"order={result['value_writer']['order']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
