#!/usr/bin/env python3
"""Bind the node #115 d1 signing callback slot to the address-encoding field."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SIZE = 105_896_032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXPECTED_FDES = {
    0x240eef0: 0x240f26a,
    0x24580c0: 0x245812b,
    0x442d000: 0x442d480,
    0x4428520: 0x44290b4,
    0x4433f90: 0x443431f,
    0x46e6d30: 0x46e6f78,
}
TEXT_WITNESSES = {
    # The SendToEvmWithData payload serializer emits the field before the
    # address-encoding enum using its explicit camel-case name and length 20.
    0x240f185: '4d8b4424504d8b4c2458488d1584e41dfe488d7c2408b9140000004c89f6e868a00400',
    # Its next value serializer receives a field-context pointer at context+0x60.
    0x240f20b: '498d542460488d7c24084c89f6e8a38e0400',
    # Both dispatch arms remove the 8-byte Action tag; serializer arm then calls 0x240eef0.
    0x2bced39: '4883c608',
    0x2bced9e: 'e84d0184ff',
    # The d1 method arm removes the same tag before calling its method slot.
    0x36c3696: '4883c6084c8934240fb6d2488d7c24204989cd4d89c44d89cfff159357e202',
    # The field serializer handles the UnvalidatedBridgeEpoch enum spelling.
    0x24580c0: '41574156534889d3807e0b007429488d05832000feba040000004989fe4889f74989f74889c6e8650619004c89fe4c89f74883f8027519488d154f9619feb90b0000004989d85b415e415fe9a035e1ff48b9000000000000008048890f48894708488957105b415e415fc3',
    # The signing method calls the object stored at +0x60 and passes the
    # adjacent metadata/data fields; its 32-byte return enters the typed record.
    0x442d179: '498b442460498b542468498d742478498b4c2470488d7c2450ff10',
    0x442d194: '0f104424500f104c24600f118c24280100000f11842418010000',
    # The method passes the record whose +0x60 slot holds those 32 returned bytes.
    0x442d30a: '48 8b b4 24 d0 01 00 00 48 8d 7c 24 50 48 8d 94 24 b8 00 00 00 e8 0c 9a 2b 00'.replace(' ', ''),
    # The bridge wrapper forwards the same record pointer to the typed-data wrapper.
    0x46e6d44: '48 8d 7c 24 60 48 89 d6 e8 3f d2 d4 ff'.replace(' ', ''),
    # The typed-data wrapper preserves its input record, then calls the mapped hash helper.
    0x4433fa0: '4989f6',
    0x44340ef: '4c89f6ff1580680b02',
    # The hash helper preserves the record base and dispatches through its +0x60 object.
    0x4428531: '4989f7',
    0x44289b2: '498b4760498b5768498d7778498b4f70488dbc24a0010000ff10',
    # After the indirect callback returns, it reads a pointer/length pair and rejects negative lengths.
    0x44289cc: '4c8bac24a80100004c8ba424b00100004d85e47910',
    # It then invokes the returned object's method at +0x20 with that pointer/length pair.
    0x4428a32: '488b8424a0010000488dbc24b80100004c89ee4c89e2ff5020',
}
RODATA_WITNESSES = {
    0x5ed61a: b'destinationRecipientaddressEncoding',
    0x5f174d: b'UnvalidatedBridgeEpoch',
}
EIP712_TYPE = ('HyperliquidTransaction:SendToEvmWithData('
               'string hyperliquidChain,address payload_multi_sig_user,address outer_signer,'
               'string token,string amount,string source_dex,string destination_recipient,'
               'string address_encoding,uint32 destination_chain_id,uint64 gas_limit,bytes data,uint64 nonce)')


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
    _exact_str(EIP712_TYPE, "eip712 type")
    _exact_dict(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_dict(RODATA_WITNESSES, "rodata witnesses")
    _exact_pinned(RODATA_WITNESSES, "rodata witnesses")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))
    _exact_dict(TEXT_WITNESSES, "text witnesses")
    _exact_pinned(TEXT_WITNESSES, "text witnesses")

def require(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    if not condition:
        raise ValueError(message)


def read_at(data, section, va, size):
    _exact_image_data(data, "data")
    _exact_dict(section, "section")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    require(section['address'] <= va and va + size <= section['address'] + section['size'],
            f'{va:#x}: span is outside {section["name"]}')
    offset = section['offset'] + va - section['address']
    require(offset + size <= len(data), f'{va:#x}: span is outside file')
    return data[offset:offset + size]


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
    text = next(s for s in secs if s['name'] == '.text' and s['type'] != 8)
    rodata = next(s for s in secs if s['name'] == '.rodata' and s['type'] != 8)
    fdes = {fde['start']: fde['end'] for _, rows in [eh_frame_records(data, secs)] for fde in rows}
    for start, end in EXPECTED_FDES.items():
        require(fdes.get(start) == end,
                f'FDE mismatch at {start:#x}: observed {fdes.get(start)!r}, expected {end:#x}')

    instruction_evidence = {}
    for va, witness in TEXT_WITNESSES.items():
        raw = read_at(data, text, va, len(bytes.fromhex(witness)))
        require(raw.hex() == witness, f'instruction witness mismatch at {va:#x}: {raw.hex()}')
        instruction_evidence[hex(va)] = raw.hex()
    literal_evidence = {}
    for va, expected in RODATA_WITNESSES.items():
        raw = read_at(data, rodata, va, len(expected))
        require(raw == expected, f'rodata witness mismatch at {va:#x}: {raw!r}')
        literal_evidence[hex(va)] = raw.decode('ascii')

    schema_path = ROOT / 'research/work-items/action-wire-typed-data-structs-115/eip712.tsv'
    schema_rows = [line.split('\t') for line in schema_path.read_text(encoding='utf-8').splitlines()]
    require(any(len(row) >= 2 and row[0] == '0x44290c0' and row[1] == EIP712_TYPE
                for row in schema_rows), 'existing typed-data evidence lacks the exact d1 builder schema')
    arms_path = ROOT / 'research/work-items/RE-010-action-serialize-tag-dispatch-115/arms.tsv'
    arm_rows = [line.split('\t') for line in arms_path.read_text(encoding='utf-8').splitlines()]
    require(any(len(row) == 11 and row[0] == '0x2bce570' and row[1] == '75'
                and row[4] == 'SendToEvmWithData' and row[9] == '0x240eef0'
                for row in arm_rows), 'existing action serializer evidence lacks the d1 payload serializer binding')

    return {
        'target': {'release': 115, 'size': len(data), 'sha256': digest,
                   'coordinate': 'ELF virtual address'},
        'scope': 'field identity and typed-data handoff for the unresolved d1 action-method callback at variant-input+0x60',
        'fdes': [{'start': hex(a), 'end': hex(b), 'bytes': b - a}
                 for a, b in sorted(EXPECTED_FDES.items())],
        'observations': [
            {'address': '0x240f185', 'fact': 'the serializer context supplies the next field call with 20-byte name at 0x5ed61a and value words from context+0x50/+0x58; the bytes spell destinationRecipient'},
            {'address': '0x240f20b', 'fact': 'the next field-value call passes the serializer-context pointer context+0x60 to 0x24580c0; the adjacent 15 target bytes at 0x5ed61a+20 spell addressEncoding'},
            {'address': '0x2bced39', 'fact': 'the index-75 SendToEvmWithData serializer arm advances RSI by 8 bytes to the variant payload and calls 0x240eef0'},
            {'address': '0x36c3696', 'fact': 'the index-75 d1 method arm also advances RSI by 8 bytes before calling the method slot relocated to 0x442d000'},
            {'address': '0x24580c0', 'fact': 'the selected enum serializer branch passes the 11-byte variant label UnvalidatedBridgeEpoch to its serializer helper'},
            {'address': '0x442d192', 'fact': 'after the d1 arm advances the enum pointer by 8 bytes, the signing method invokes the first function pointer at variant-input+0x60, passing variant-input+0x78 and qwords at +0x68/+0x70; it copies 32 returned bytes into its local typed-data record'},
            {'address': '0x442d30a', 'fact': 'the method passes a local record based at rsp+0xb8 to 0x46e6d30; the 32-byte callback return stored at rsp+0x118 is record+0x60'},
            {'address': '0x46e6d44', 'fact': 'the bridge wrapper passes that record pointer to 0x4433f90'},
            {'address': '0x44340f2', 'fact': '0x4433f90 forwards the unchanged record pointer through relocation slot 0x64ea978 to typed-data hash helper 0x4428520'},
            {'address': '0x44289ca', 'fact': '0x4428520 loads qwords from record+0x60/+0x68/+0x70, passes record+0x78, and invokes the function pointer at the object stored in record+0x60'},
            {'address': '0x44289cc', 'fact': 'after that call, the helper reads qwords from callback-result rsp+0x1a8 and rsp+0x1b0; it sign-checks the latter and routes negative values to an error path'},
            {'address': '0x4428a32', 'fact': 'on the nonnegative path, the helper allocates/copies using the returned pointer and length, then invokes the method at the callback result first-qword object base +0x20 with that pointer and length'},
            {'address': '0x44290c0', 'fact': 'the existing target-bound EIP-712 builder schema orders address_encoding:string immediately after destination_recipient:string and before destination_chain_id:uint32'},
        ],
        'inference': [
            'The serializer and d1 method dispatch tables both bind index 75 to SendToEvmWithData and each arm advances the enum pointer by 8 bytes. Serializer field-name/order evidence places addressEncoding immediately after destinationRecipient; the existing EIP-712 schema places address_encoding in the same relative order. Together these support identifying variant-input+0x60 as the addressEncoding/address_encoding callback field. This is an explicit crosswalk inference: the serializer context pointer at its own +0x60 is not asserted to be the same memory address as the method input.',
            'The 32-byte return from the d1 method callback occupies the address_encoding field slot in the typed-data record and is later consumed as a callable field object by the hash helper. It is not established as a final string hash; the concrete callable target and its output semantics remain unknown.',
            'The hash helper consumes the callback-produced result as an object with a pointer/length pair and a method dispatched at object-base+0x20. This records the observed ABI flow only; it does not establish a Rust-level type or which bytes the callback produces.',
        ],
        'unresolved': [
            'concrete callback/vtable target and the producer that populates variant-input+0x60',
            'the concrete function pointer and behavior of the field object returned by the d1 callback',
            "the returned object's concrete method implementation and the bytes emitted for each address-encoding variant",
            'runtime enum values, production digest, signature verification, replay checks, and error ordering',
        ],
        'instruction_witnesses': instruction_evidence,
        'literal_witnesses': literal_evidence,
        'typed_data_schema': EIP712_TYPE,
        'serializer_binding': {'enum_fde': '0x2bce570', 'variant_index': 75,
                               'variant': 'SendToEvmWithData', 'serializer': '0x240eef0',
                               'evidence': 'RE-010-action-serialize-tag-dispatch-115/arms.tsv'},
        'limitations': [
            'FDE extents are unwind ranges, not source-level function boundaries.',
            'The executable was read statically and was not run or emulated.',
            'The relationship from serializer field order and typed-data field order to the method variant-input offset is an explicit crosswalk inference; serializer-context offsets are a separate base, and no production callback result is claimed.',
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
    print('verified node115 d1 addressEncoding field object handoff into typed-data callback; concrete output remains unresolved')


if __name__ == '__main__':
    main()
