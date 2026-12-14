#!/usr/bin/env python3
"""Node #115: Locus field 14 `pmu` is a required non-negative integer (u64).

Open PR #6589 mapped the 16 field arms of the MessagePack Locus visitor
0x332c430 and noted that arm 14 (`pmu`, at 0x332ca3c) calls no separate
decoder. This tool checks what that arm reads:

1. Arm 14 first tests the seen flag at rsp+0xa0. If it is already 1, it
   jumps to 0x3330010, which loads the name `pmu` (0x794eb4, 3 bytes) for
   the duplicate-field error.
2. Otherwise it reads one MessagePack marker byte inline, classifies it, and
   calls the value reader through slot 0x64dfeb0. That slot has one
   R_X86_64_RELATIVE relocation to 0x14b7aa0.
3. On result tag 9 it keeps the 8-byte value at rsp+0x2a8 and sets the seen
   flag to 1.
4. 0x14b7aa0 dispatches markers 0xc0..0xe0 through the table 0x462eb4:
   - positive fixint, u8, u16, u32 and u64 store the number and tag 9;
   - i8 to i64 and negative fixint keep a value >= 0 and report a negative
     one as an unexpected signed integer (tag 2);
   - f32 is widened and reported as an unexpected float (tag 3);
   - true and false are reported as an unexpected bool (tag 0);
   - nil, and other markers, are rejected.
   This is the shape of a u64 visitor.
5. If `pmu` is missing at the end, the visitor loads the name `pmu` and the
   template `missing field `...`` (0x4325c4) and calls the error builder
   0x3046740. No default value is stored.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, RIP-relative references, one relocation, function
starts from .eh_frame_hdr, and strings. The captured binary is not executed.
objdump and readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import bisect
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections, unwind_index

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-locus-pmu-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LOCUS = 0x332c430
ARM = 0x332ca3c
DUPLICATE = 0x3330010
SLOT = 0x64dfeb0
READER = 0x14b7aa0
TABLE = 0x462eb4
ERROR_BUILDER = 0x3046740
NAME = 0x794eb4
TEMPLATE = 0x4325c4
FLOAT_ERROR = 0x15165f0
BOOL_ERROR = 0x1513c80

PINS = {   # address -> (bytes, meaning)
    ARM: ('4883bc24a000000001', 'arm 14: seen flag compared with 1'),
    0x332d80f: ('488dbc24700c00004c89fe', 'arm 14: result buffer and reader state'),
    0x332d820: ('0fb68424700c0000488b8c24780c00003c09', 'arm 14: result tag compared with 9'),
    0x332d838: ('48898c24a8020000b801000000488984 24a0000000'.replace(' ', ''),
                'arm 14: 8-byte value kept at rsp+0x2a8, seen flag set to 1'),
    0x333001f: ('48c78424f802000003000000', 'duplicate: name length 3'),
    0x332fb72: ('f68424a000000001757a', 'end: seen flag tested'),
    0x332fb8b: ('48c78424e000000003000000', 'missing: name length 3'),
    0x14b7aa5: ('440fb6c2418d8040ffffff83f820774b', 'reader: marker - 0xc0, at most 0x20'),
    0x14b7abc: ('496304804c01c0', 'reader: table load'),
    0x14b7b09: ('c60702885701884f02', 'reader: other marker -> error tag 2'),
    0x14b7b9e: ('84c90f889f0100000fb6c148894708', 'reader: fixint >= 0 kept, < 0 rejected'),
    0x14b7cff: ('480fca48894610 48894e18 48895708'.replace(' ', ''), 'reader: u64 read big-endian'),
    0x14b7d0e: ('c60709', 'reader: success tag 9'),
    0x14b7cb1: ('4885d27954', 'reader: i64 kept only when >= 0'),
    0x14b7d5a: ('c644243802', 'reader: unexpected signed integer, tag 2'),
    0x15165f8: ('f30f5ac0f20f11442440c644243803', 'f32: widened, unexpected float tag 3'),
    0x1513c88: ('40887424 39c644243800'.replace(' ', ''), 'bool: unexpected bool tag 0'),
}
# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {
    0x332ca45: ('0f84', 6, DUPLICATE),
    0x332fbcd: ('e8', 5, ERROR_BUILDER),
    0x14b7ba0: ('0f88', 6, 0x14b7d45),
    0x14b7d37: ('e8', 5, BOOL_ERROR),
}
# lea site -> (target, string expected there or None)
LEAS = {
    DUPLICATE: (NAME, b'pmu'),
    0x332fb7c: (NAME, b'pmu'),
    0x332fbb6: (TEMPLATE, b'\x0fmissing field `'),
    0x14b7ab5: (TABLE, None),
}
SLOT_CALL = 0x332d81a
# marker -> (table target, meaning)
MARKERS = {
    0xc0: (0x14b7d1a, 'nil rejected'),
    0xc1: (0x14b7b09, 'unused marker rejected'),
    0xc2: (0x14b7d2f, 'false rejected'),
    0xc3: (0x14b7d2b, 'true rejected'),
    0xca: (0x14b7ac5, 'f32 rejected'),
    0xcc: (0x14b7b77, 'u8'),
    0xcd: (0x14b7be9, 'u16'),
    0xce: (0x14b7b54, 'u32'),
    0xcf: (0x14b7cc0, 'u64'),
    0xcb: (0x14b7c1e, 'f64 (body not pinned)'),
    0xd0: (0x14b7c5c, 'i8'),
    0xd1: (0x14b7bb2, 'i16'),
    0xd2: (0x14b7b1b, 'i32'),
    0xd3: (0x14b7c8d, 'i64'),
    0xe0: (0x14b7b9e, 'fixint'),
}
# site -> function that holds it (from .eh_frame_hdr)
HOLDERS = {
    ARM: LOCUS, SLOT_CALL: LOCUS, DUPLICATE: LOCUS, 0x332fb72: LOCUS, 0x332fbcd: LOCUS,
    0x14b7ab5: READER, 0x14b7d0e: READER, 0x14b7d5a: READER, 0x1516602: FLOAT_ERROR,
    0x1513c8d: BOOL_ERROR,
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
    if type(value) not in (Path, type(Path())):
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
            if type(key) not in (str, int, bytes, tuple):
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


def _exact_tables():
    _exact_int(ARM, "arm", 1 << 64, -(1 << 63))
    _exact_int(BOOL_ERROR, "bool error", 1 << 64, -(1 << 63))
    _exact_int(DUPLICATE, "duplicate", 1 << 64, -(1 << 63))
    _exact_int(ERROR_BUILDER, "error builder", 1 << 64, -(1 << 63))
    _exact_int(FLOAT_ERROR, "float error", 1 << 64, -(1 << 63))
    _exact_dict(HOLDERS, "holders")
    _exact_pinned(HOLDERS, "holders")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(LOCUS, "locus", 1 << 64, -(1 << 63))
    _exact_dict(MARKERS, "markers")
    _exact_pinned(MARKERS, "markers")
    _exact_int(NAME, "name", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_int(READER, "reader", 1 << 64, -(1 << 63))
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SLOT, "slot", 1 << 64, -(1 << 63))
    _exact_int(SLOT_CALL, "slot call", 1 << 64, -(1 << 63))
    _exact_int(TABLE, "table", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")
    _exact_int(TEMPLATE, "template", 1 << 64, -(1 << 63))


def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_int(size, "size")
    _exact_tables()
    hits = [s for s in sections(data)
            if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(hits) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = hits[0]['offset'] + va - hits[0]['address']
    return data[off:off + size]


def rel_target(data, va, length):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_int(length, "length", 64)
    _exact_tables()
    return va + length + struct.unpack('<i', read_va(data, va + length - 4, 4))[0]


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
            raise ValueError(f'branch at {site:#x} is not to {target:#x}')
        out[hex(site)] = hex(target)
    return out


def leas(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (target, text) in LEAS.items():
        if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != target:
            raise ValueError(f'lea at {site:#x} is not to {target:#x}')
        if text is not None and read_va(data, target, len(text)) != text:
            raise ValueError(f'string at {target:#x} is not {text!r}')
        out[hex(site)] = hex(target)
    return out


def relocation(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot")
    _exact_tables()
    rela = [s for s in sections(data) if s['name'] == '.rela.dyn']
    if len(rela) != 1 or rela[0]['size'] % 24:
        raise ValueError('invalid relocation table')
    hits = []
    for off in range(rela[0]['offset'], rela[0]['offset'] + rela[0]['size'], 24):
        where, info, addend = struct.unpack_from('<QQq', data, off)
        if where == slot:
            hits.append((info, addend))
    if len(hits) != 1 or hits[0][0] != 8:
        raise ValueError(f'slot {slot:#x} has no single relative relocation')
    return hits[0][1]


def slot_call(data):
    _exact_data(data)
    _exact_tables()
    if read_va(data, SLOT_CALL, 2) != b'\xff\x15' or rel_target(data, SLOT_CALL, 6) != SLOT:
        raise ValueError(f'call at {SLOT_CALL:#x} is not through slot {SLOT:#x}')
    target = relocation(data, SLOT)
    if target != READER:
        raise ValueError(f'slot {SLOT:#x} is relocated to {target:#x}, not {READER:#x}')
    return {'site': hex(SLOT_CALL), 'slot': hex(SLOT), 'relocated_to': hex(target)}


def markers(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for marker, (target, meaning) in MARKERS.items():
        got = TABLE + struct.unpack('<i', read_va(data, TABLE + 4 * (marker - 0xc0), 4))[0]
        if got != target:
            raise ValueError(f'table entry for marker {marker:#x} is {got:#x}, not {target:#x}')
        out[hex(marker)] = {'arm': hex(got), 'meaning': meaning}
    return out


def holders(data):
    _exact_data(data)
    _exact_tables()
    _, entries = unwind_index(data)
    starts = [e['start'] for e in entries]
    out = {}
    for site, func in HOLDERS.items():
        i = bisect.bisect_right(starts, site) - 1
        if i < 0 or starts[i] != func or not site < entries[i]['next_index_upper_bound']:
            raise ValueError(f'site {site:#x} is not in function {func:#x}')
        out[hex(site)] = hex(func)
    return out


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'field': {'locus_index': 14, 'key': 'pmu', 'arm': hex(ARM), 'visitor': hex(LOCUS)},
        'value': {
            'reader': slot_call(data),
            'kind': 'u64 visitor: non-negative integers kept; negative, float, bool and nil rejected',
            'stored_at': 'rsp+0x2a8 (8 bytes)',
            'markers': markers(data),
        },
        'duplicate': {'branch': hex(DUPLICATE), 'name': 'pmu'},
        'missing': {'error_builder': hex(ERROR_BUILDER), 'template': hex(TEMPLATE),
                    'default': 'none'},
        'branches': jumps(data),
        'references': leas(data),
        'holders': holders(data),
        'meaning_of_pmu_name': 'not proven',
        'links': {'locus_arms': '#6589'},
        'pins': len(PINS),
        'gates_changed': False,
    }


def render(result):
    _exact_result(result)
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
    print(f"pins={result['pins']} markers={len(result['value']['markers'])} "
          f"reader={result['value']['reader']['relocated_to']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
