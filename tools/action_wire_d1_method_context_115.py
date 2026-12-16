#!/usr/bin/env python3
"""Trace the node #115 d1 action-method dispatch and its signing-wrapper handoff."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SIZE = 105_896_032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SLOT_TARGETS = {
    0x64e8e48: 0x442d000,
    0x64ea978: 0x4428520,
    0x64ea980: 0x44290c0,
}
EXPECTED_FDES = {
    0x36c3180: 0x36c5348,
    0x442d000: 0x442d480,
    0x46e6d30: 0x46e6f78,
    0x4433f90: 0x443431f,
}
WITNESSES = {
    # Variant index 75 / nominal tag 0xd1 arm: preserve arg7, narrow edx,
    # advance the payload pointer and call slot 0x64e8e48.
    0x36c3696: '4883c6084c8934240fb6d2488d7c24204989cd4d89c44d89cfff159357e202',
    # Caller checks the target method's 16-bit result discriminator against 0x1a2.
    0x36c36b5: '0fb74424200f104424220f29842490020000',
    0x442d000: '554157415641554154534881ec9801',
    # Load the nested dynamic-call operands from the method input and call its first slot.
    0x442d179: '498b442460498b542468498d742478498b4c2470488d7c2450ff10',
    # Copy the dynamic call's two 16-byte output lanes into a 32-byte local record.
    0x442d194: '0f104424500f104c24600f118c24280100000f11842418010000',
    # Forward incoming arg7 as RSI, the local record as RDX, then direct-call 0x46e6d30.
    0x442d30a: '488bb424d0010000488d7c2450488d9424b8000000e80c9a2b00',
    # Branch on the wrapper tag and materialize the successful 0x1a2 result form.
    0x442d324: '807c245001750f488b4424584889430866b97e00eb550fb74424556689442474',
    # The intermediate caller forwards its result record to wrapper 0x4433f90.
    0x46e6d30: '415741564154534881ec380100004989f64889fb488d7c24604889d6e8',
    0x46e6d4c: 'e83fd2d4ff',
    # Wrapper reaches the relocated digest helper; its relocation reaches builder 0x44290c0.
    0x44340ef: '4c89f6ff1580680b02',
}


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
    _exact_dict(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_path(ROOT, "root")
    _exact_dict(SLOT_TARGETS, "slot targets")
    _exact_pinned(SLOT_TARGETS, "slot targets")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_dict(WITNESSES, "witnesses")
    _exact_pinned(WITNESSES, "witnesses")

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def file_offset(data, sec, va, size):
    _exact_image_data(data, "data")
    _exact_dict(sec, "sec")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    require(sec['address'] <= va and va + size <= sec['address'] + sec['size'],
            f'{va:#x}: span is outside {sec["name"]}')
    offset = sec['offset'] + va - sec['address']
    require(offset + size <= len(data), f'{va:#x}: span is outside the file')
    return offset


def relocation_targets(data, secs, wanted):
    _exact_image_data(data, "data")
    if type(secs) not in (list, tuple):
        raise ValueError("secs must be an exact list or tuple")
    _exact_dict(wanted, "wanted")
    matches = [s for s in secs if s['name'] == '.rela.dyn' and s['type'] == 4]
    require(len(matches) == 1, 'expected one file-backed .rela.dyn')
    section = matches[0]
    entry_size = 24
    require(section['size'] % entry_size == 0, '.rela.dyn size is not a multiple of Elf64_Rela')
    found = {}
    for pos in range(section['offset'], section['offset'] + section['size'], entry_size):
        slot, info, addend = struct.unpack_from('<QQq', data, pos)
        if slot not in wanted:
            continue
        require(slot not in found, f'duplicate relocation at {slot:#x}')
        require((info & 0xffffffff) == 8 and (info >> 32) == 0,
                f'{slot:#x}: expected symbol-free R_X86_64_RELATIVE')
        found[slot] = addend
    require(found == wanted, f'relocation target mismatch: {found!r}')
    return [{'slot': hex(slot), 'relocation_type': 'R_X86_64_RELATIVE', 'addend': hex(target)}
            for slot, target in sorted(found.items())]


def extract(data, *, expected_digest=TARGET_SHA256):
    _exact_image_data(data, "data")
    if expected_digest is not None:
        _exact_str(expected_digest, "expected_digest")
    _exact_tables()
    digest = hashlib.sha256(data).hexdigest()
    if expected_digest is not None:
        require(len(data) == TARGET_SIZE and digest == expected_digest,
                f'target size/SHA-256 mismatch: size={len(data)}, sha256={digest}')

    secs = sections(data)
    text_sections = [s for s in secs if s['name'] == '.text' and s['type'] != 8]
    require(len(text_sections) == 1, 'expected one file-backed .text section')
    text = text_sections[0]
    fde_map = {fde['start']: fde['end'] for _, fdes in [eh_frame_records(data, secs)] for fde in fdes}
    for start, end in EXPECTED_FDES.items():
        require(fde_map.get(start) == end,
                f'FDE mismatch at {start:#x}: observed {fde_map.get(start)!r}, expected {end:#x}')

    observed = {}
    for va, expected_hex in WITNESSES.items():
        raw = data[file_offset(data, text, va, len(bytes.fromhex(expected_hex))):
                   file_offset(data, text, va, len(bytes.fromhex(expected_hex))) + len(bytes.fromhex(expected_hex))]
        require(raw.hex() == expected_hex, f'instruction witness mismatch at {va:#x}: {raw.hex()}')
        observed[hex(va)] = raw.hex()

    relocations = relocation_targets(data, secs, SLOT_TARGETS)
    return {
        'target': {'release': 115, 'size': len(data), 'sha256': digest,
                   'coordinate': 'ELF virtual address'},
        'scope': 'one d1 action-method dispatch, its nested callback boundary, and the digest-wrapper handoff',
        'text': {'address': hex(text['address']), 'file_offset': hex(text['offset']), 'size': text['size']},
        'fdes': [{'start': hex(start), 'end': hex(end), 'bytes': end - start}
                 for start, end in sorted(EXPECTED_FDES.items())],
        'reused_action_binding': {
            'index': 75, 'nominal_tag': '0xd1', 'rust_variant': 'SendToEvmWithData',
            'wire_name': 'sendToEvmWithData', 'source_file': 'RE-017-node115-action-admission-binding/bindings.tsv',
            'dispatch_arm_source': 'PR #7082, action-wire-variant-methods-115/arms.tsv',
        },
        'dispatch': {
            'call_site': '0x36c36af', 'slot': '0x64e8e48', 'relocated_target': '0x442d000',
            'register_arguments': {
                'rdi': 'address of local 16-bit-result/record output at caller rsp+0x20',
                'rsi': 'incoming payload pointer advanced by 8 bytes',
                'rdx': 'zero-extended incoming dl',
                'rcx': 'incoming rcx preserved', 'r8': 'incoming r8 preserved', 'r9': 'incoming r9 preserved',
            },
            'stack_argument_7': 'incoming r14 stored at caller rsp before the indirect call',
            'post_call': 'reads a 16-bit result at caller rsp+0x20 and compares it with 0x1a2',
        },
        'method': {
            'entry': '0x442d000',
            'nested_indirect_call': {
                'site': '0x442d192', 'target': 'first qword loaded from input+0x60',
                'arguments': {
                    'rdi': 'local output at method rsp+0x50',
                    'rsi': 'address input+0x78', 'rdx': 'qword input+0x68', 'rcx': 'qword input+0x70',
                },
                'output': 'copies 32 bytes from local rsp+0x50..0x70 to local rsp+0x118..0x138',
            },
            'intermediate_call': {
                'site': '0x442d31f', 'target': '0x46e6d30',
                'arguments': {
                    'rdi': 'local 16-bit-result/record output at method rsp+0x50',
                    'rsi': 'incoming stack argument 7 (loaded from method rsp+0x1d0)',
                    'rdx': 'address of local record at method rsp+0xb8',
                },
            },
            'wrapper_result': {
                'wrapper': '0x4433f90', 'caller': '0x46e6d4c',
                'tag_branch': 'tag 1 follows the 0x7e result path; any other tag follows the 0x1a2 record path',
            },
            'digest_chain': [
                {'slot': '0x64ea978', 'target': '0x4428520'},
                {'slot': '0x64ea980', 'target': '0x44290c0'},
                {'builder_type': 'HyperliquidTransaction:SendToEvmWithData(string hyperliquidChain,address payload_multi_sig_user,address outer_signer,string token,string amount,string source_dex,string destination_recipient,string address_encoding,uint32 destination_chain_id,uint64 gas_limit,bytes data,uint64 nonce)',
                 'source_file': 'action-wire-typed-data-structs-115/eip712.tsv'},
            ],
        },
        'instruction_witnesses': observed,
        'relocations': relocations,
        'claim_boundary': {
            'observed': [
                'the d1 arm calls the relocated method target 0x442d000',
                'the method reads a callback pointer from input+0x60 and calls it with the recorded operands',
                'the method forwards a local record and incoming stack argument 7 into 0x46e6d30',
                '0x46e6d30 calls wrapper 0x4433f90, which reaches the mapped digest helper and builder',
            ],
            'unresolved': [
                'concrete nested callback target and source object producer',
                'meaning of the callback-produced 32-byte object',
                'actual runtime field values and production digest',
                'signature verification and replay/nonce behavior',
            ],
        },
        'limitations': [
            'FDE extents are unwind ranges and do not prove source-level function identity.',
            'This is static byte/relocation evidence; the captured executable was not run or emulated.',
            'No signature, production digest, or private-key behavior is claimed.',
        ],
    }


def main(argv=None):
    _exact_argv(argv)
    _exact_tables()
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--binary', type=Path, default=TARGET)
    args = parser.parse_args(argv)
    report = extract(args.binary.read_bytes())
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / 'records.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f"verified tag=0xd1 method=0x442d000 callback=unresolved digest-wrapper=0x4433f90")


if __name__ == '__main__':
    main()
