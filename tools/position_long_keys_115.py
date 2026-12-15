#!/usr/bin/env python3
"""Node #115 position decoder 0x1bb6b90: field keys, long key names, defaults.

Open PR #6224 mapped the position writer (keys s, l, M, f, e). This tool
checks the decoder side:

1. The decoder 0x1bb6b90 matches each map key with one of two matchers:
   0x2d129d0 for a string key that passes the UTF-8 check (slot 0x64dfca8),
   and 0x183e010 for a key that fails it or comes as binary bytes.
2. Both matchers accept a key of length 1 to 11 only (`dec; cmp 0xa; ja`),
   and map the same keys to the same field index:
   s / szi -> 0, l / leverage -> 1, M -> 2, f / cum_funding -> 3,
   e / entry_ntl -> 4, any other key -> 5.
   `margin_table_id` is 15 bytes, so it is index 5 (skipped).
3. The field table 0x59c45c sends index 0..4 to the field decoders and
   index 5 to the skip function 0x19ccaf0.
4. A field seen twice gives `duplicate field` with the one-byte name.
5. At the end of the map, a missing field gets a default: s 0, e 0,
   l tag 0 with 0x14 (20), M 0x14 (20; also when the decoded M is 0),
   f 0, 0, 0.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
call targets and strings. The captured binary is not executed. objdump and
readelf are not started. Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-position-long-keys-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

DECODER = 0x1bb6b90
MATCH_BYTES = 0x183e010   # key not valid UTF-8, or binary key
MATCH_STR = 0x2d129d0     # key valid UTF-8
SKIP = 0x19ccaf0

PINS = {   # address -> (bytes, meaning)
    0x183e010: ('ffca83fa0a0f8734010000488d052adfc6fe48630c904801c1ffe10fb60683c0b383f8260f8715010000488d'
                '0d37dfc6fe486304814801c8ffe0b002884701c60709c3803e6c0f85f3000000807e01650f85e9000000807e'
                '02760f85df000000807e03650f85d5000000807e04720f85cb000000807e05610f85c1000000807e06670f85'
                'b7000000b001807e076574ace9aa000000803e730f85a1000000807e017a0f8597000000807e02690f858d00'
                '000031c0884701c60709c3803e65757f807e016e7579807e02747573807e0372756d807e04797567807e055f'
                '7561807e066e755b807e07747555b004807e086c0f8446ffffffeb47803e637542807e0175753c807e026d75'
                '36807e035f7530807e0466752a807e05757524807e066e751e807e07647518807e08697512807e096e750cb0'
                '03807e0a670f84fdfeffffb005884701c60709c3b003884701c60709c3b004884701c60709c3b001884701c6'
                '0709c3',
                'byte-key matcher, whole function'),
    0x2d129d0: ('4889f848ffca4883fa0a0f87b1000000488d0d41d28ffd486314914801caffe20fb60e83c1b383f9260f8792'
                '000000488d154ed28ffd48630c8a4801d1ffe1b102884801c60009c348b96c6576657261676548390e756ab1'
                '01884801c60009c30fb70e81f1737a00000fb6560283f2696609ca754c31c9884801c60009c348b9656e7472'
                '795f6e7448330e0fb656084883f26c4809ca7529b104884801c60009c348b963756d5f66756e6448330e48ba'
                '5f66756e64696e67483356034809ca7409b105884801c60009c3b103884801c60009c3',
                'string-key matcher, whole function'),
    0x1bb71fc: ('ff15a68a920483bc24b00000000175244889e74889ee4c89e2e8f66dc8ff803c2409752d0fb6442401884424'
                '51c644245009eb5c488bb424b8000000488b9424c00000004c89ed4c89efe885b71501',
                'UTF-8 check; error -> byte matcher, ok -> string matcher'),
    0x1bb73a0: ('4889ef4889c6e8656cc8ff',
                'binary key -> byte matcher'),
    0x1bb6cb4: ('48c78424d800000000000000c78424d000000002000000488d6c24504c8d2585579efe4989e5c74424480000'
                '000048c78424200100000000000048c78424e000000000000000',
                'map start: fields unset (l tag 2, M 0), field table 0x59c45c'),
    0x1bb728f: ('4c8d25c6519efe',
                'field table 0x59c45c after a key'),
    0x1bb6e4a: ('0fb64424503c090f851f0a00000fb6442451496304844c01e0ffe0',
                'jump on field index'),
    0x1bb6e65: ('4883bc24d8000000010f843c1100004c89f6b9030000004c89ef488d1587d3a3fee865f5c1ff',
                'index 0 s: duplicate check, 0x17d63f0 with name Szi'),
    0x1bb6f97: ('83bc24d0000000020f852f1000004c89f64c89efe800f3bfff',
                'index 1 l: 0x17b62b0'),
    0x1bb6f07: ('837c2448000f85b91000004c89f64c89efe8e3ed15010fb604243c09',
                'index 2 M: 0x2d15d00'),
    0x1bb6f36: ('4883bc2420010000010f847d1000004c89f64c89ef31d2e81e7ff7ff',
                'index 3 f: 0x1b2ee70'),
    0x1bb6eb6: ('4883bc24e0000000010f84f41000004c89f6b9030000004c89ef488d159fa9a3fee894d8c1ff',
                'index 4 e: 0x17d4770 with name Ntl'),
    0x1bb6d80: ('4c89ef4c89f6ba01000000e8605de1ff',
                'index 5: skip value 0x19ccaf0'),
    0x2d15d00: ('488d15380d90fdb90d000000e99feeacfe',
                'M decoder: name MarginTableId, length 13'),
    0x1bb7fb0: ('488d051d08a1feeb22488d05650da1feeb19488d05c609a1feeb10488d05d114a1feeb07488d05b909a1fe48'
                '898424b000000048c78424b800000001000000',
                'duplicate field names, length 1'),
    0x1bb7b1b: ('31c0f68424d800000001488b942458010000480f44d0f68424e0000000014c8b8c24400100004c0f44c88bac'
                '24d000000083fd02b914000000448b9c24ec000000440f44d90f44e8448b7424484585f6440f44f1f6842420'
                '010000014c8b8424480100004c0f44c0488b8c2460010000480f44c8488bbc2450010000480f44f8',
                'end of map: defaults for missing fields'),
    0x1bb7649: ('31c941be140000004531c931d241bb1400000031ed4531c031ff',
                'empty map: same defaults'),
}

FIELD_TABLE = 0x59c45c
FIELD_ARMS = {0: 0x1bb6e65, 1: 0x1bb6f97, 2: 0x1bb6f07, 3: 0x1bb6f36, 4: 0x1bb6eb6, 5: 0x1bb6d80}
FIELD_NAMES = {0: 's', 1: 'l', 2: 'M', 3: 'f', 4: 'e'}

# call site -> target
CALLS = {0x1bb7215: MATCH_BYTES, 0x1bb73a6: MATCH_BYTES, 0x1bb7246: MATCH_STR,
         0x1bb6e86: 0x17d63f0, 0x1bb6fab: 0x17b62b0, 0x1bb6f18: 0x2d15d00,
         0x1bb6f4d: 0x1b2ee70, 0x1bb6ed7: 0x17d4770, 0x1bb6d8b: SKIP}

# lea site -> (string address, length, text)
STRINGS = {0x1bb6e7f: (0x5f420d, 3, 'Szi'), 0x1bb6ed0: (0x5f1876, 3, 'Ntl'),
           0x2d15d00: (0x616a3f, 13, 'MarginTableId'),
           0x1bb7fb0: (0x5c87d4, 1, 's'), 0x1bb7fb9: (0x5c8d25, 1, 'e'),
           0x1bb7fc2: (0x5c898f, 1, 'f'), 0x1bb7fcb: (0x5c94a3, 1, 'M'),
           0x1bb7fd4: (0x5c8994, 1, 'l')}

# Each matcher: length table (lengths 1..11), first-byte table for length 1
# (bytes 'M'..'s'), and for each key the arm, the compare sites and the
# site that sets the field index.
MATCHERS = {
    'bytes': {
        'function': MATCH_BYTES, 'cap_site': 0x183e012, 'cap_op': b'\x83\xfa', 'length_table': 0x4abf4c,
        'byte_table': 0x4abf78, 'other': 0x183e14f, 'index_op': 0xb0, 'zero_op': 'c0',
        'single': {'s': 0x183e0c2, 'l': 0x183e16a, 'M': 0x183e04a, 'f': 0x183e158, 'e': 0x183e161},
        'long': {
            'szi': (0x183e0a5, [0x183e0a5, 0x183e0ae, 0x183e0b8], 0x183e0c2),
            'leverage': (0x183e053, [0x183e053, 0x183e05c, 0x183e066, 0x183e070, 0x183e07a,
                                     0x183e084, 0x183e08e, 0x183e09a], 0x183e098),
            'entry_ntl': (0x183e0cb, [0x183e0cb, 0x183e0d0, 0x183e0d6, 0x183e0dc, 0x183e0e2,
                                      0x183e0e8, 0x183e0ee, 0x183e0f4, 0x183e0fc], 0x183e0fa),
            'cum_funding': (0x183e108, [0x183e108, 0x183e10d, 0x183e113, 0x183e119, 0x183e11f,
                                        0x183e125, 0x183e12b, 0x183e131, 0x183e137, 0x183e13d,
                                        0x183e145], 0x183e143),
        },
    },
    'string': {
        'function': MATCH_STR, 'cap_site': 0x2d129d6, 'cap_op': b'\x48\x83\xfa', 'length_table': 0x60fc28,
        'byte_table': 0x60fc54, 'other': 0x2d12a91, 'index_op': 0xb1, 'zero_op': 'c9',
        'single': {'s': 0x2d12a45, 'l': 0x2d12a27, 'M': 0x2d12a0f, 'f': 0x2d12a9a, 'e': 0x2d12a68},
        'long': {   # key -> (arm, [(immediate address, size, key offset)], index site)
            'szi': (0x2d12a30, [(0x2d12a35, 2, 0), (0x2d12a3f, 1, 2)], 0x2d12a45),
            'leverage': (0x2d12a18, [(0x2d12a1a, 8, 0)], 0x2d12a27),
            'entry_ntl': (0x2d12a4e, [(0x2d12a50, 8, 0), (0x2d12a62, 1, 8)], 0x2d12a68),
            'cum_funding': (0x2d12a71, [(0x2d12a73, 8, 0), (0x2d12a80, 8, 3)], 0x2d12a9a),
        },
    },
}
KEY_INDEX = {'s': 0, 'szi': 0, 'l': 1, 'leverage': 1, 'M': 2, 'f': 3, 'cum_funding': 3,
             'e': 4, 'entry_ntl': 4}
MAX_KEY_LENGTH = 11
DEFAULT_SITE = 0x1bb7b4f    # mov ecx, 0x14 used for leverage and M
L_UNSET_SITE = 0x1bb7b4c    # cmp ebp, 2 (l tag 2 = not seen)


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
    _exact_dict(CALLS, "calls")
    _exact_pinned(CALLS, "calls")
    _exact_int(DECODER, "decoder", 1 << 64, -(1 << 63))
    _exact_int(DEFAULT_SITE, "default site", 1 << 64, -(1 << 63))
    _exact_dict(FIELD_ARMS, "field arms")
    _exact_pinned(FIELD_ARMS, "field arms")
    _exact_dict(FIELD_NAMES, "field names")
    _exact_pinned(FIELD_NAMES, "field names")
    _exact_int(FIELD_TABLE, "field table", 1 << 64, -(1 << 63))
    _exact_dict(KEY_INDEX, "key index")
    _exact_pinned(KEY_INDEX, "key index")
    _exact_int(L_UNSET_SITE, "l unset site", 1 << 64, -(1 << 63))
    _exact_dict(MATCHERS, "matchers")
    _exact_pinned(MATCHERS, "matchers")
    _exact_int(MATCH_BYTES, "match bytes", 1 << 64, -(1 << 63))
    _exact_int(MATCH_STR, "match str", 1 << 64, -(1 << 63))
    _exact_int(MAX_KEY_LENGTH, "max key length", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SKIP, "skip", 1 << 64, -(1 << 63))
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")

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


def rel32(data, va, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    return va + length + struct.unpack('<i', read_va(data, va + length - 4, 4))[0]


def table(data, base, i):
    _exact_data(data)
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    _exact_int(i, "i", 1 << 128, -(1 << 128))
    return base + struct.unpack('<i', read_va(data, base + 4 * i, 4))[0]


def pin_check(data):
    _exact_data(data)
    _exact_tables()
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def calls(data):
    _exact_data(data)
    _exact_tables()
    for site, target in CALLS.items():
        if read_va(data, site, 1) != b'\xe8' or rel32(data, site, 5) != target:
            raise ValueError(f'call at {site:#x} is not to {target:#x}')
    return {hex(k): hex(v) for k, v in CALLS.items()}


def strings(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (addr, length, text) in STRINGS.items():
        if read_va(data, site + 1, 1) != b'\x8d' or rel32(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if read_va(data, addr, length) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'length': length, 'text': text}
    return out


def index_at(data, m, site):
    _exact_data(data)
    _exact_dict(m, "matcher")
    _exact_value(m, "matcher")
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    raw = read_va(data, site, 2)
    if raw[0] == m['index_op']:
        return raw[1]
    if raw == bytes.fromhex('31' + m['zero_op']):
        return 0
    raise ValueError(f'no field index set at {site:#x}')


def spell_bytes(data, sites):
    _exact_data(data)
    _exact_list(sites, "sites")
    for _s in sites:
        _exact_int(_s, "site", 1 << 128, -(1 << 128))
    out = b''
    for site in sites:
        raw = read_va(data, site, 4)
        if raw[:2] == b'\x80\x3e':
            off, ch = 0, raw[2]
        elif raw[:2] == b'\x80\x7e':
            off, ch = raw[2], raw[3]
        else:
            raise ValueError(f'no byte compare at {site:#x}')
        if off != len(out):
            raise ValueError(f'compare at {site:#x} checks byte {off}, not {len(out)}')
        out += bytes([ch])
    return out.decode()


def spell_string(data, parts):
    _exact_data(data)
    _exact_list(parts, "parts")
    for _p in parts:
        _exact_tuple(_p, "part", 3)
        for _v in _p:
            _exact_int(_v, "part field", 1 << 128, -(1 << 128))
    key = bytearray(max(off + size for _, size, off in parts))
    for site, size, off in parts:
        key[off:off + size] = read_va(data, site, size)
    return key.decode()


def matcher(data, name, m):
    _exact_data(data)
    _exact_str(name, "name")
    _exact_dict(m, "matcher")
    _exact_value(m, "matcher")
    cap = read_va(data, m['cap_site'], len(m['cap_op']) + 1)
    if cap[:-1] != m['cap_op']:
        raise ValueError(f'{name} matcher length check changed')
    imm = cap[-1]
    if imm + 1 != MAX_KEY_LENGTH:
        raise ValueError(f'{name} matcher accepts keys up to {imm + 1} bytes')
    keys = {}
    for key, arm in m['single'].items():
        got = table(data, m['byte_table'], ord(key) - 0x4d)
        if got != arm:
            raise ValueError(f'{name} matcher sends {key!r} to {got:#x}, not {arm:#x}')
        keys[key] = index_at(data, m, arm)
    if table(data, m['length_table'], 0) == m['other']:
        raise ValueError(f'{name} matcher has no one-byte key path')
    for key, (arm, parts, idx_site) in m['long'].items():
        got = table(data, m['length_table'], len(key) - 1)
        if got != arm:
            raise ValueError(f'{name} matcher sends length {len(key)} to {got:#x}, not {arm:#x}')
        spelled = spell_bytes(data, parts) if name == 'bytes' else spell_string(data, parts)
        if spelled != key:
            raise ValueError(f'{name} matcher arm {arm:#x} matches {spelled!r}, not {key!r}')
        keys[key] = index_at(data, m, idx_site)
    for length in range(2, MAX_KEY_LENGTH + 1):
        if length not in {len(k) for k in m['long']} and table(data, m['length_table'], length - 1) != m['other']:
            raise ValueError(f'{name} matcher has an unlisted key of length {length}')
    if index_at(data, m, m['other']) != 5:
        raise ValueError(f'{name} matcher other-key index changed')
    if keys != KEY_INDEX:
        raise ValueError(f'{name} matcher key indexes changed: {keys}')
    return {'function': hex(m['function']), 'max_key_length': MAX_KEY_LENGTH,
            'keys': keys, 'other_index': 5}


def fields(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for idx, arm in FIELD_ARMS.items():
        got = table(data, FIELD_TABLE, idx)
        if got != arm:
            raise ValueError(f'field index {idx} goes to {got:#x}, not {arm:#x}')
        out[str(idx)] = {'arm': hex(arm), 'field': FIELD_NAMES.get(idx, 'skip')}
    return out


def defaults(data):
    _exact_data(data)
    _exact_tables()
    if read_va(data, DEFAULT_SITE, 5) != bytes.fromhex('b914000000'):
        raise ValueError('leverage / M default changed')
    if read_va(data, L_UNSET_SITE, 3) != bytes.fromhex('83fd02'):
        raise ValueError('l unset tag changed')
    return {'s': 0, 'l': {'tag': 0, 'leverage': 0x14}, 'M': 0x14, 'f': [0, 0, 0], 'e': 0,
            'M_decoded_zero': 'replaced by 0x14 (test r14d; cmove)'}


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'decoder': hex(DECODER),
        'matchers': {name: matcher(data, name, m) for name, m in MATCHERS.items()},
        'field_table': {'address': hex(FIELD_TABLE), 'entries': fields(data)},
        'calls': calls(data),
        'strings': strings(data),
        'defaults': defaults(data),
        'rejected_long_name': {'margin_table_id': 'length 15 > 11 -> index 5 (skipped)'},
        'links': {'writer': '#6224 (0x4634470, 0x448ae20)', 'per_user_value': '#6239'},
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
    keys = result['matchers']['string']['keys']
    print(f"pins={result['pins']} keys={sorted(keys)} max_key_length={MAX_KEY_LENGTH}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
