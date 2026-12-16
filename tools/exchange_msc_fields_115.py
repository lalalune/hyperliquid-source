#!/usr/bin/env python3
"""Bind the node #115 Exchange field `msc` type and its 12 field names (90th stage).

Continues the Exchange field map (open PR #6095, 'msc' is Exchange index 58 at
box +0x3908..+0x3a00) and the Locus map (open PR #6097). This tool binds:

1. the Exchange seq visitor 0x49da420 decodes element 58 with 0x488f5c0
   (call 0x49df2fa), which calls the struct deserialiser 0x490d9b0; a missing
   element 58 raises invalid_length(0x3a) (0x49df969);
2. 0x490d9b0's expecting record 0x6497dc8 points to
   "struct ExchangeMisc with 12 elements" (0x90f523, 36 bytes);
3. map form: the field identifier comes from slot 0x64e3a28; its index byte
   selects a case through jump table 0x825408 (indices 0..11 are fields,
   12 ignores, 13 ends); each field case tests an "already set" slot and
   jumps to a duplicate-field block that loads the field name and length;
   the names in index order are
   uta mou sgd sog tde tce i mtpt pmc sre vpv aci;
4. field 6 `i` is decoded by 0x47922c0 (call 0x490e0e9) into a (u64, byte)
   pair stored at rsp+0x408 / rsp+0x238; 0x47922c0 writes byte 2 for a
   msgpack nil (0xc0, at 0x47923bf/0x47923c3), otherwise the decoded pair;
5. assembly: msc is built at rsp+0x2e8 and copied out with a 0xf8-byte copy
   (0x490f33a..0x490f34a); `i`'s u64 lands at rsp+0x388 = msc+0xa0 and its
   byte at rsp+0x390 = msc+0xa8, with an unset field (3) mapped to 2.
   With msc at Exchange box +0x3908 (layout A, #6095) these are box
   +0x39a8 / +0x39b0: the simulate-panic stop pair from #6090/#6091.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va, fixed, rip_target, relative_relocations, direct_calls

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-exchange-msc-fields-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

EXCHANGE_VISITOR = 0x49da420
ELEMENT_DECODE = 0x488f5c0
MSC_DESER = 0x490d9b0
FIELD_DECODER_I = 0x47922c0
EXPECTING_RECORD = 0x6497dc8
EXPECTING_STR = (0x90f523, b'struct ExchangeMisc with 12 elements')
IDENT_SLOT = 0x64e3a28
JUMP_TABLE = 0x825408
MSC_BOX_A = 0x3908

# (index, case va, jcc va, jcc bytes, name-block va, name va, name length)
FIELDS = (
    (0, 0x490dc51, 0x490dc63, '0f8566250000', 0x49101cf, 0x90f505, 3),
    (1, 0x490dfde, 0x490dff1, '0f85d7220000', 0x49102ce, 0x90f508, 3),
    (2, 0x490decf, 0x490ded8, '0f8545240000', 0x4910323, 0x90f50b, 3),
    (3, 0x490df27, 0x490df30, '0f85ef210000', 0x4910125, 0x90f50e, 3),
    (4, 0x490ddc7, 0x490ddcf, '0f8551220000', 0x4910026, 0x90f511, 3),
    (5, 0x490e08c, 0x490e094, '0f85e11f0000', 0x491007b, 0x90f514, 3),
    (6, 0x490e0d0, 0x490e0d8, '0f859b210000', 0x4910279, 0x90e933, 1),
    (7, 0x490df89, 0x490df8f, '0f84e5210000', 0x491017a, 0x459e64, 4),
    (8, 0x490e1c8, 0x490e1d0, '0f854e200000', 0x4910224, 0x90f517, 3),
    (9, 0x490de33, 0x490de39, '0f8540210000', 0x490ff7f, 0x90f51a, 3),
    (10, 0x490e124, 0x490e133, '0f85971f0000', 0x49100d0, 0x90f51d, 3),
    (11, 0x490dd81, 0x490dd8a, '0f85e5250000', 0x4910375, 0x90f520, 3),
)

FIXED = {
    # Exchange visitor: element 58 decode, Err (3) and missing (2) checks, invalid_length(0x3a)
    0x49df34c: '4883f903',              # cmp rcx, 3
    0x49df371: '83bc245001000002',      # cmp dword [rsp+0x150], 2
    0x49df969: 'be3a000000',            # mov esi, 0x3a
    # field 6 case: unset test, decode, store pair
    0x490e0d0: '80bc243802000003',      # cmp byte [rsp+0x238], 3
    0x490e100: '488b842430010000',      # mov rax, [rsp+0x130]
    0x490e108: '4889842408040000',      # mov [rsp+0x408], rax
    0x490e110: '0fb6842438010000',      # movzx eax, byte [rsp+0x138]
    0x490e118: '88842438020000',        # mov [rsp+0x238], al
    # 0x47922c0: nil -> byte 2; Some -> (u64, byte)
    0x47923bf: '3cc0',                  # cmp al, 0xc0
    0x47923c3: 'c6431002',              # mov byte [rbx+0x10], 2
    0x479240c: '48894308',              # mov [rbx+0x8], rax
    0x4792410: '884b10',                # mov [rbx+0x10], cl
    # assembly: byte (unset 3 -> 2), u64, output copy
    0x490f0b7: '80f903',                # cmp cl, 3
    0x490f0bd: 'ba02000000',            # mov edx, 2
    0x490f0c2: '0f45d1',                # cmovne edx, ecx
    0x490f288: '488bb42408040000',      # mov rsi, [rsp+0x408]
    0x490f290: '4889b42488030000',      # mov [rsp+0x388], rsi   (msc+0xa0)
    0x490f298: '88942490030000',        # mov [rsp+0x390], dl    (msc+0xa8)
    0x490f33a: '488db424e8020000',      # lea rsi, [rsp+0x2e8]   (msc+0x0)
    0x490f342: 'baf8000000',            # mov edx, 0xf8
    0x490f347: '4889df',                # mov rdi, rbx
}
REFERENCES = (
    (0x49df2fa, b'\xe8', 5, ELEMENT_DECODE),
    (0x488f5e3, b'\xe8', 5, MSC_DESER),
    (0x490dc29, b'\xff\x15', 6, IDENT_SLOT),
    (0x490dc41, b'\x48\x8d\x0d', 7, JUMP_TABLE),
    (0x490e0e9, b'\xe8', 5, FIELD_DECODER_I),
    (0x490f34a, b'\xff\x15', 6, 0x64df508),
)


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
    _exact_int(ELEMENT_DECODE, "element decode", 1 << 512, -(1 << 512))
    _exact_int(EXCHANGE_VISITOR, "exchange visitor", 1 << 512, -(1 << 512))
    _exact_int(EXPECTING_RECORD, "expecting record", 1 << 512, -(1 << 512))
    _exact_tuple(EXPECTING_STR, "expecting str")
    _exact_pinned(EXPECTING_STR, "expecting str")
    _exact_tuple(FIELDS, "fields")
    _exact_pinned(FIELDS, "fields")
    _exact_int(FIELD_DECODER_I, "field decoder i", 1 << 512, -(1 << 512))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(IDENT_SLOT, "ident slot", 1 << 512, -(1 << 512))
    _exact_int(JUMP_TABLE, "jump table", 1 << 512, -(1 << 512))
    _exact_int(MSC_BOX_A, "msc box a", 1 << 512, -(1 << 512))
    _exact_int(MSC_DESER, "msc deser", 1 << 512, -(1 << 512))
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")

def bind(data, fdes):
    _exact_image_data(data, "data")
    if type(fdes) not in (list, tuple):
        raise ValueError("fdes must be an exact list or tuple")
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    if rel.get(EXPECTING_RECORD) != EXPECTING_STR[0]:
        raise ValueError('expecting record changed')
    if struct.unpack('<Q', read_va(data, EXPECTING_RECORD + 8, 8))[0] != len(EXPECTING_STR[1]):
        raise ValueError('expecting length changed')
    if read_va(data, EXPECTING_STR[0], len(EXPECTING_STR[1])) != EXPECTING_STR[1]:
        raise ValueError('expecting string changed')
    if rel.get(IDENT_SLOT) is None:
        raise ValueError('identifier slot not relocated')

    fields = []
    for index, case, jcc, jcc_bytes, block, name_va, length in FIELDS:
        entry = struct.unpack('<i', read_va(data, JUMP_TABLE + 4 * index, 4))[0]
        if JUMP_TABLE + entry != case:
            raise ValueError(f'jump table entry {index} changed')
        fixed(data, jcc, jcc_bytes)
        if jcc + 6 + struct.unpack('<i', bytes.fromhex(jcc_bytes)[2:])[0] != block:
            raise ValueError(f'field {index} duplicate branch changed')
        if rip_target(data, block, b'\x48\x8d\x05', 7) != name_va:
            raise ValueError(f'field {index} name pointer changed')
        fixed(data, block + 12, '48c7442428%02x000000' % length)
        name = read_va(data, name_va, length).decode()
        fields.append({'index': index, 'name': name, 'case': hex(case), 'name_va': hex(name_va)})
    names = [f['name'] for f in fields]
    if names != ['uta', 'mou', 'sgd', 'sog', 'tde', 'tce', 'i', 'mtpt', 'pmc', 'sre', 'vpv', 'aci']:
        raise ValueError('field names changed')
    tail = [struct.unpack('<i', read_va(data, JUMP_TABLE + 4 * k, 4))[0] + JUMP_TABLE for k in (12, 13)]
    calls = direct_calls(data, MSC_DESER)

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'element_58': {
            'visitor': hex(EXCHANGE_VISITOR),
            'decode_call': '0x49df2fa -> %s -> %s (call 0x488f5e3)' % (hex(ELEMENT_DECODE), hex(MSC_DESER)),
            'missing': 'tag 2 -> invalid_length(0x3a) at 0x49df969; tag 3 = Err',
        },
        'type': {
            'expecting_record': hex(EXPECTING_RECORD),
            'expecting': EXPECTING_STR[1].decode(),
            'deserialiser_direct_calls': [hex(v) for v in calls],
        },
        'fields': fields,
        'identifier': 'slot %s -> %s; index byte -> jump table %s; 12 -> %s (ignore), 13 -> %s (end)'
                      % (hex(IDENT_SLOT), hex(rel[IDENT_SLOT]), hex(JUMP_TABLE), hex(tail[0]), hex(tail[1])),
        'field_i': {
            'decoder': hex(FIELD_DECODER_I) + ' (nil 0xc0 -> byte 2; else (u64, byte))',
            'temps': {'u64': 'rsp+0x408', 'byte': 'rsp+0x238 (3 = unset)'},
            'output': {'msc+0xa0': 'u64 (0x490f290)', 'msc+0xa8': 'byte, unset 3 -> 2 (0x490f298)'},
            'box_layout_a': {'+0x39a8': 'i u64', '+0x39b0': 'i byte'},
        },
        'output_copy': 'rsp+0x2e8 -> out, 0xf8 bytes (0x490f33a..0x490f34a)',
        'gates_changed': False,
    }


def render(result):
    _exact_dict(result, "result")
    _exact_tables()
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _exact_path_or_text(binary, "binary")
    _exact_path_or_text(output, "output")
    _exact_tables()
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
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
    print('ExchangeMisc fields=%s' % ' '.join(f['name'] for f in result['fields']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
