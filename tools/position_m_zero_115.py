#!/usr/bin/env python3
"""Node #115 position field M: the decoder rejects 0 and the writer skips 20.

Open PR #6453 found that the position decoder 0x1bb6b90 gives a missing M
the default 0x14 (20), and that its end-of-map code also turns an M of 0
into 20. Open PR #6224 mapped the position writer 0x448ae20. This tool
checks whether M can change on a write and read:

1. The M arm of the decoder (0x1bb6f07) treats a stored 0 as "not seen"
   (duplicate check `cmp dword [rsp+0x48],0`), calls 0x2d15d00 and keeps
   the 4-byte result at rsp+0x48.
2. 0x2d15d00 jumps to 0x17e4bb0 with the name `MarginTableId`, which reads
   the value through slot 0x64e25d8. The slot is relocated to 0x34861d0.
3. 0x34861d0 picks an arm by MessagePack marker (jump table 0x78db10).
   Every integer arm tests the value for zero (or for <= 0, or for the
   range 1..0xffffffff) and sends a failing value to the error code at
   0x34864c8. That code builds `invalid value: ..., expected ...` with
   the expected text `a nonzero u32` (0x38dbaa0).
4. The writer 0x448ae20 reads M at +0x38, counts the field only when
   M != 0x14, and skips the `M` key and value when M == 0x14.

So the decoder never gives 0 to the M arm, a missing M reads as 20, and
the writer leaves out only 20. The tool only compares fixed bytes at fixed
addresses, jump-table entries, branch and call targets, relocation values
and strings. The captured binary is not executed. objdump and readelf are
not started. Addresses are ELF virtual addresses.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-position-m-zero-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

M_ARM = 0x1bb6f07
M_DECODER = 0x2d15d00
NAMED_READ = 0x17e4bb0
INT_SLOT = 0x64e25d8
INT_READ = 0x34861d0
MARKER_TABLE = 0x78db10      # markers 0xc0..0xe0
ERROR_ZERO = 0x34864c8       # Unsigned(0)
ERROR_SIGNED = (0x34864d3, 0x34864d7, 0x348654c)
ERROR_UNSIGNED = 0x34864e3   # Unsigned(value) for a u64 out of range
EXPECTED_VTABLE_FMT = 0x646c068
EXPECTED_FMT = 0x38dbaa0
WRITER = 0x448ae20

PINS = {   # address -> (bytes, meaning)
    0x1bb6f07: ('837c2448000f85b91000004c89f64c89efe8e3ed15010fb604243c090f85950e0000'
                '8b44240489442448e964feffff',
                'decoder M arm: 0 means not seen; call 0x2d15d00; keep u32 at rsp+0x48'),
    0x2d15d00: ('488d15380d90fdb90d000000e99feeacfe',
                'M decoder: name MarginTableId (13), jump 0x17e4bb0'),
    0x17e4cd4: ('0fb6d10fb6c84889e7ff15f5d8cf040fb604248b4c24043c09750f894b04c60309'
                '4889d84883c4305bc3',
                'named read: call slot 0x64e25d8; tag 9 keeps the u32'),
    0x3486230: ('4585c0750d84c90f85b9000000e986020000',
                'positive fixint: value 0 -> 0x34864c8'),
    0x34862bc: ('488b46184885c00f8452010000488b561048ffc80fb60a48ffc2488956104889461885'
                'c90f84e2010000894f04e977010000',
                'u8: test ecx; je 0x34864c8'),
    0x3486334: ('488b4610488b4e184883f902723d4883c1fe0fb7104883c0024889461048894e1866'
                '85d20f846a01000066c1c2080fb7c2894704e9f8000000',
                'u16: test dx; je 0x34864c8'),
    0x3486286: ('488b4610488b4e184883f9040f82e70000004883c1fc8b104883c0044889461048894e'
                '1885d20f84160200000fca895704e9a9010000',
                'u32: test edx; je 0x34864c8'),
    0x34863fe: ('488b4e10488b56184883fa087326',
                'u64: 8 bytes left -> 0x3486432'),
    0x3486432: ('4883c2f8488b014883c108480fc848894e104889561848b900000000ffffffff488d14'
                '0848ffc14839ca0f8281000000894704',
                'u64: value - 2^32 below 2^64 - 2^32 + 1 (0 or > 0xffffffff) -> 0x34864e3'),
    0x348638b: ('488b46184885c00f8483000000488b561048ffc8480fbe0a48ffc24889561048894618'
                '4885c90f8e95010000894f04e9a6000000',
                'i8: test rcx; jle 0x348654c'),
    0x3486301: ('488b4610488b4e184883f90272704883c1fe0fb71066c1c2084883c0024889461048'
                '894e186685d27f37480fbfc2e9a3010000',
                'i16: test dx; jg ok, else 0x34864d7'),
    0x3486254: ('488b4610488b4e184883f9040f82190100004883c1fc8b104883c0040fca48894610'
                '48894e1885d27f364863c2e951020000',
                'i32: test edx; jg ok, else 0x34864d7'),
    0x34863bf: ('488b4e10488b56184883fa08723f4883c2f8488b014883c108480fc848894e104889'
                '561848b900000000ffffffff488d140848ffc14839ca7369e9d9000000',
                'i64: range 1..0xffffffff, else 0x34864d7'),
    0x34862ee: ('84c90f8edd010000',
                'negative fixint: jle 0x34864d3'),
    0x34864c8: ('48c744244000000000eb15480fbec14889442440c644243802eb0a4889442440c64424'
                '3801488d4424074889442408488d05525bfe024889442410488d4424384889442418'
                '488b05bc9905034889442420488d4424084889442428488d05263b0a01488944243048'
                '8d353505fcfc488d5424184889fbe8fd01bcff',
                'error: Unexpected (1 unsigned / 2 signed), expected vtable 0x646c050, '
                'template 0x446a6b, call 0x3046740'),
    0x38dbaa0: ('488b3e488b4608488b4018488d35fb9606fdba0d000000ffe0',
                'expected text: a nonzero u32 (13)'),
    0x448ae5d: ('448b4338488b5328488b4b304c8b3e4531e448894c24284885c9410f95c431ed4489'
                '4424244183f814400f95c5',
                'writer: M from +0x38; field count +1 only when M != 0x14'),
    0x448aff4: ('837c2424147459488d4b38488d35bb6334fc488d7c2410ba01000000e81bdd1b00',
                'writer: M == 0x14 skips; else key M (1) and value +0x38'),
    0x1bb7b4c: ('83fd02b914000000448b9c24ec000000440f44d90f44e8448b7424484585f6440f44f1',
                'decoder end of map: M 0 (not seen) -> 0x14'),
}

# marker -> (arm, zero-test site, test bytes, branch site, branch opcode, branch length,
#            jmp site, error). With no jmp site the branch goes to the error.
# With a jmp site the branch skips the error for a good value, and the jmp
# at that site goes to the error.
ZERO_TESTS = {
    0xcc: (0x34862bc, 0x34862de, '85c9', 0x34862e0, '0f84', 6, None, ERROR_ZERO),
    0xcd: (0x3486334, 0x3486355, '6685d2', 0x3486358, '0f84', 6, None, ERROR_ZERO),
    0xce: (0x3486286, 0x34862aa, '85d2', 0x34862ac, '0f84', 6, None, ERROR_ZERO),
    0xd0: (0x348638b, 0x34863ae, '4885c9', 0x34863b1, '0f8e', 6, None, 0x348654c),
    0xd1: (0x3486301, 0x3486326, '6685d2', 0x3486329, '7f', 2, 0x348632f, 0x34864d7),
    0xd2: (0x3486254, 0x348627a, '85d2', 0x348627c, '7f', 2, 0x3486281, 0x34864d7),
    0xe0: (0x34862ee, 0x34862ee, '84c9', 0x34862f0, '0f8e', 6, None, 0x34864d3),
}
# u64 and i64 take a range test: movabs rcx,0xffffffff00000000;
# lea rdx,[rax+rcx]; inc rcx; cmp rdx,rcx. Only 1..0xffffffff pass.
# marker -> (arm, movabs site, branch site, branch opcode, branch length, jmp site, error)
RANGE_TESTS = {
    0xcf: (0x34863fe, 0x3486448, 0x348645c, '0f82', 6, None, ERROR_UNSIGNED),
    0xd3: (0x34863bf, 0x34863e3, 0x34863f7, '73', 2, 0x34863f9, 0x34864d7),
}
FIXINT = (0x3486235, '84c9', 0x3486237, 0x348623d, ERROR_ZERO)   # test cl; jne ok; jmp error
ERROR_TAGS = {ERROR_ZERO: (0x34864c8, '48c744244000000000', 'Unsigned(0)'),
              0x34864e3: (0x34864e3, '4889442440c644243801', 'Unsigned(value)')}

# call / jmp site -> (opcode bytes, instruction length, target)
JUMPS = {0x1bb6f18: ('e8', 5, M_DECODER), 0x2d15d0c: ('e9', 5, NAMED_READ),
         0x348653e: ('e8', 5, 0x3046740), 0x448b010: ('e8', 5, 0x4648d30),
         0x448aff9: ('74', 2, 0x448b054)}

# lea site -> (string address, length, text)
STRINGS = {0x2d15d00: (0x616a3f, 13, 'MarginTableId'),
           0x38dbaab: (0x9451ad, 13, 'a nonzero u32'),
           0x448afff: (0x7d13c1, 1, 'M'),
           0x348652f: (0x446a6b, 1, '\x0f')}
TEMPLATE = {0x446a6c: 'invalid value: ', 0x446a7d: ', expected '}

M_DEFAULT = 0x14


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
    _exact_tuple(ERROR_SIGNED, "error signed")
    _exact_pinned(ERROR_SIGNED, "error signed")
    _exact_dict(ERROR_TAGS, "error tags")
    _exact_pinned(ERROR_TAGS, "error tags")
    _exact_int(ERROR_UNSIGNED, "error unsigned", 1 << 64, -(1 << 63))
    _exact_int(ERROR_ZERO, "error zero", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_FMT, "expected fmt", 1 << 64, -(1 << 63))
    _exact_int(EXPECTED_VTABLE_FMT, "expected vtable fmt", 1 << 64, -(1 << 63))
    _exact_tuple(FIXINT, "fixint")
    _exact_pinned(FIXINT, "fixint")
    _exact_int(INT_READ, "int read", 1 << 64, -(1 << 63))
    _exact_int(INT_SLOT, "int slot", 1 << 64, -(1 << 63))
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(MARKER_TABLE, "marker table", 1 << 64, -(1 << 63))
    _exact_int(M_ARM, "m arm", 1 << 64, -(1 << 63))
    _exact_int(M_DECODER, "m decoder", 1 << 64, -(1 << 63))
    _exact_int(M_DEFAULT, "m default", 1 << 64, -(1 << 63))
    _exact_int(NAMED_READ, "named read", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_dict(RANGE_TESTS, "range tests")
    _exact_pinned(RANGE_TESTS, "range tests")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_dict(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_path(TARGET, "target")
    _exact_dict(TEMPLATE, "template")
    _exact_pinned(TEMPLATE, "template")
    _exact_int(WRITER, "writer", 1 << 64, -(1 << 63))
    _exact_dict(ZERO_TESTS, "zero tests")
    _exact_pinned(ZERO_TESTS, "zero tests")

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


def table(data, base, i):
    _exact_data(data)
    _exact_int(base, "base", 1 << 128, -(1 << 128))
    _exact_int(i, "i", 1 << 128, -(1 << 128))
    return base + struct.unpack('<i', read_va(data, base + 4 * i, 4))[0]


def relative_relocations(data):
    _exact_data(data)
    _exact_tables()
    rel = {}
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        for va, info, addend in struct.iter_unpack('<QQq', data[sec['offset']:sec['offset'] + sec['size']]):
            if info & 0xffffffff == 8:
                rel[va] = addend
    return rel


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


def strings(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (addr, length, text) in STRINGS.items():
        if read_va(data, site + 1, 1) != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if read_va(data, addr, length) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'length': length, 'text': text}
    for addr, text in TEMPLATE.items():
        if read_va(data, addr, len(text)) != text.encode():
            raise ValueError(f'template piece at {addr:#x} is not {text!r}')
    out['template'] = 'invalid value: {}, expected {}'
    return out


def slots(data):
    _exact_data(data)
    _exact_tables()
    rel = relative_relocations(data)
    want = {INT_SLOT: INT_READ, EXPECTED_VTABLE_FMT: EXPECTED_FMT}
    for slot, target in want.items():
        if rel.get(slot) != target:
            raise ValueError(f'slot {slot:#x} is not relocated to {target:#x}')
    call = read_va(data, 0x17e4cdd, 6)
    if call[:2] != b'\xff\x15' or 0x17e4cdd + 6 + struct.unpack('<i', call[2:])[0] != INT_SLOT:
        raise ValueError('named read does not call slot 0x64e25d8')
    return {hex(k): hex(v) for k, v in want.items()}


def branch(data, site, op, length, jmp, error):
    _exact_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_hex_text(op, "op")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    if jmp is not None:
        _exact_int(jmp, "jmp", 1 << 128, -(1 << 128))
    _exact_int(error, "error", 1 << 128, -(1 << 128))
    if read_va(data, site, len(op) // 2) != bytes.fromhex(op):
        return False
    got = rel_target(data, site, length)
    if jmp is None:
        return got == error
    return got != error and read_va(data, jmp, 1) == b'\xe9' and rel_target(data, jmp, 5) == error


def zero_rejected(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for marker, (arm, test_site, test, br, op, length, jmp, error) in ZERO_TESTS.items():
        if table(data, MARKER_TABLE, marker - 0xc0) != arm:
            raise ValueError(f'marker {marker:#x} does not go to {arm:#x}')
        if read_va(data, test_site, len(test) // 2) != bytes.fromhex(test):
            raise ValueError(f'marker {marker:#x}: zero test changed at {test_site:#x}')
        if not branch(data, br, op, length, jmp, error):
            raise ValueError(f'marker {marker:#x}: zero does not reach the error {error:#x}')
        out[hex(marker)] = {'arm': hex(arm), 'error': hex(error)}
    for marker, (arm, movabs, br, op, length, jmp, error) in RANGE_TESTS.items():
        if table(data, MARKER_TABLE, marker - 0xc0) != arm:
            raise ValueError(f'marker {marker:#x} does not go to {arm:#x}')
        want = bytes.fromhex('48b900000000ffffffff488d140848ffc14839ca')
        if read_va(data, movabs, len(want)) != want:
            raise ValueError(f'marker {marker:#x}: range test changed at {movabs:#x}')
        if not branch(data, br, op, length, jmp, error):
            raise ValueError(f'marker {marker:#x}: out-of-range value does not reach {error:#x}')
        out[hex(marker)] = {'arm': hex(arm), 'error': hex(error), 'accepts': '1..0xffffffff'}
    test_site, test, br, jmp, error = FIXINT
    if read_va(data, 0x3486230, 3) != bytes.fromhex('4585c0'):
        raise ValueError('positive fixint path changed')
    if read_va(data, test_site, 2) != bytes.fromhex(test) or read_va(data, br, 2) != b'\x0f\x85':
        raise ValueError('positive fixint zero test changed')
    if read_va(data, jmp, 1) != b'\xe9' or rel_target(data, jmp, 5) != error:
        raise ValueError('positive fixint 0 does not reach the error')
    out['fixint'] = {'arm': '0x3486230', 'error': hex(error)}
    for error, (site, raw, meaning) in ERROR_TAGS.items():
        if read_va(data, site, len(raw) // 2) != bytes.fromhex(raw):
            raise ValueError(f'error entry {site:#x} ({meaning}) changed')
    return out


def writer(data):
    _exact_data(data)
    _exact_tables()
    head = read_va(data, 0x448ae5d, 4)
    if head != bytes.fromhex('448b4338'):
        raise ValueError('writer does not read M at +0x38')
    count = read_va(data, 0x448ae82, 8)
    if count != bytes.fromhex('4183f814400f95c5'):
        raise ValueError('writer field count no longer tests M != 0x14')
    skip = read_va(data, 0x448aff4, 5)
    if skip != bytes.fromhex('837c242414') or read_va(data, 0x448ae7d, 5) != bytes.fromhex('4489442424'):
        raise ValueError('writer no longer skips M == 0x14')
    if read_va(data, 0x448affb, 4) != bytes.fromhex('488d4b38'):
        raise ValueError('writer value is not +0x38')
    return {'function': hex(WRITER), 'field_offset': '+0x38', 'skips_when': M_DEFAULT,
            'counts_field_when': f'M != {M_DEFAULT:#x}'}


def decoder(data):
    _exact_data(data)
    _exact_tables()
    arm = read_va(data, M_ARM, 5)
    if arm != bytes.fromhex('837c244800'):
        raise ValueError('decoder M arm no longer treats 0 as not seen')
    store = read_va(data, 0x1bb6f29, 8)
    if store != bytes.fromhex('8b44240489442448'):
        raise ValueError('decoder M arm no longer keeps the u32 at rsp+0x48')
    end = read_va(data, 0x1bb7b4f, 5) + read_va(data, 0x1bb7b63, 12)
    if end != bytes.fromhex('b914000000') + bytes.fromhex('448b7424484585f6440f44f1'):
        raise ValueError('end-of-map M default changed')
    return {'arm': hex(M_ARM), 'not_seen': 0, 'default': M_DEFAULT}


def bind(data):
    _exact_data(data)
    _exact_tables()
    pin_check(data)
    zero = zero_rejected(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'decoder_m': decoder(data),
        'm_value_decoder': {'head': hex(M_DECODER), 'named_read': hex(NAMED_READ),
                            'integer_read': hex(INT_READ), 'marker_table': hex(MARKER_TABLE),
                            'zero_rejected': zero},
        'writer_m': writer(data),
        'slots': slots(data),
        'branches': jumps(data),
        'strings': strings(data),
        'round_trip': {
            'missing': 'read as 0x14',
            '0x14': 'writer skips; read back as 0x14',
            'other nonzero u32': 'writer writes key M and the u32 at +0x38 (value encoder 0x4648d30 not read)',
            '0': 'decoder rejects (invalid value, expected a nonzero u32)',
        },
        'links': {'decoder_keys_defaults': '#6453', 'writer': '#6224 (0x4634470, 0x448ae20)'},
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
    print(f"pins={result['pins']} zero_rejected={sorted(result['m_value_decoder']['zero_rejected'])} "
          f"writer_skips={result['writer_m']['skips_when']:#x}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
