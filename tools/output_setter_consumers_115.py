#!/usr/bin/env python3
"""Bind where the node #115 output setter's result goes, and the second parent future (14th stage).

Continues #5892 and #5902. The setter 0x51cf360 (slot 0x64e7428) writes a
0xb70-byte result whose +0xae0 and +0xb18 hold the two optional values built
from setter byte +0x18. This tool binds:

1. the result's path: both pollers (0x2aeaef0, 0x2cb6500) call the setter with
   rdi = state +0xb30, later copy 0xb70 bytes from that state offset
   (r12 = rbx, the state) to the stack and pass them as rsi through slot
   0x64e7440 to 0x5a6bfb0; 0x5a6bfb0 copies them again (0xb70) and passes
   them as rsi to 0x548ce30; 0x548ce30 copies them to rsp+0x7e0, which is
   +0x7c0 of the 0x1700-byte block at rsp+0x20, copies that block to
   rsp+0x1720, and boxes 0x4e38 bytes from rsp+0x1720. So setter +0xae0 and
   +0xb18 sit at +0x12a0 and +0x12d8 of that 0x4e38-byte box;
2. the second parent future 0x2cde430: it calls 0x2b7b640 (rdi = rsp+0x410),
   rejects tag 0x10, copies the first 0x40 bytes to +0xc0, switches on
   [+0xc0] - 2 through table 0x60bfc0 (tag 2 -> 0x2cde67c, tag 3 ->
   0x2cdf519), and both cases copy +0xc8..+0xf0 to +0x220..+0x248, store mode
   byte 2 or 1 at +0x248 and call the poller 0x2cb6500 with rdi = +0x220;
3. the tagged value's origin on that path: 0x2b7b640 formats the command
   name `hl-node`, maps an error result (0x8000000000000001) to tag 0x10, and
   otherwise calls 0x564cce0 (slot 0x64e73c8) and copies its 0x98-byte
   result to rbx; 0x564cce0 calls the subcommand matcher 0x5654bf0 (slot
   0x64ebcb0) with rdi = rsp+0x20, rejects tag 0x10, and copies rsp+0x20..
   +0x98 to rbx+0x0..+0x78; the matcher stores tag 2 or 3 at [rbx] with
   rbx = rdi after calling the reader with rdi = rbx+0x8 (#5902).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-output-setter-consumers-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

SETTER_SLOT, SETTER = 0x64e7428, 0x51cf360
HANDOFF_SLOT, HANDOFF = 0x64e7440, 0x5a6bfb0
CONSUMER = 0x548ce30
MEMCPY_SLOT, ALLOC_SLOT = 0x64df508, 0x64df480
PARENT, POLLER = 0x2cde430, 0x2cb6500
CLI, CONVERT_SLOT, CONVERT = 0x2b7b640, 0x64e73c8, 0x564cce0
MATCHER_SLOT, MATCHER, READER_SLOT = 0x64ebcb0, 0x5654bf0, 0x64ebcb8
TABLE = 0x60bfc0
NAME = (0x92a890, b'hl-node')
RESULT_SIZE, BLOCK_OFFSET, BOX_SIZE = 0xb70, 0x7c0, 0x4e38
OPTION_OFFSETS = (0xae0, 0xb18)

FIXED = {
    # poller 0x2aeaef0: setter call and later hand-off of the result
    0x2aec013: '4c8db3300b0000',        # lea r14, [rbx+0xb30]
    0x2aec022: '4c89f7',                # mov rdi, r14
    0x2aec369: '4989dc',                # mov r12, rbx
    0x2aec3c2: '498db424300b0000',      # lea rsi, [r12+0xb30]
    0x2aec3ca: '4c8db424e0030000',      # lea r14, [rsp+0x3e0]
    0x2aec3d2: 'ba700b0000',            # mov edx, 0xb70
    0x2aec3d7: '4c89f7',                # mov rdi, r14
    0x2aec3ec: '4c89f6',                # mov rsi, r14
    # poller 0x2cb6500: the same
    0x2cb7633: '4c8db3300b0000',        # lea r14, [rbx+0xb30]
    0x2cb7989: '4989dc',                # mov r12, rbx
    0x2cb79e2: '498db424300b0000',      # lea rsi, [r12+0xb30]
    0x2cb79ea: '4c8db42430070000',      # lea r14, [rsp+0x730]
    0x2cb79f2: 'ba700b0000',            # mov edx, 0xb70
    0x2cb79f7: '4c89f7',                # mov rdi, r14
    0x2cb7a0c: '4c89f6',                # mov rsi, r14
    # 0x5a6bfb0: copy the result again and pass it to 0x548ce30
    0x5a6c01d: '4989f6',                # mov r14, rsi
    0x5a6c08e: '4c8da42440120000',      # lea r12, [rsp+0x1240]
    0x5a6c096: 'ba700b0000',            # mov edx, 0xb70
    0x5a6c09b: '4c89e7',                # mov rdi, r12
    0x5a6c09e: '4c89f6',                # mov rsi, r14
    0x5a6c0a1: '41ffd5',                # call r13 (memcpy)
    0x5a6c0a7: '4c89e6',                # mov rsi, r12
    # 0x548ce30: place it at block +0x7c0, copy the block, box 0x4e38 bytes
    0x548ce9b: '4989f6',                # mov r14, rsi
    0x548d6f5: '488dbc24e0070000',      # lea rdi, [rsp+0x7e0]
    0x548d6fd: 'ba700b0000',            # mov edx, 0xb70
    0x548d702: '4c89f6',                # mov rsi, r14
    0x548d705: '41ffd7',                # call r15 (memcpy)
    0x548d708: '488dbc2420170000',      # lea rdi, [rsp+0x1720]
    0x548d710: '488d742420',            # lea rsi, [rsp+0x20]
    0x548d715: 'ba00170000',            # mov edx, 0x1700
    0x548d82f: 'bf384e0000',            # mov edi, 0x4e38
    0x548d83f: '488db42420170000',      # lea rsi, [rsp+0x1720]
    0x548d847: 'ba384e0000',            # mov edx, 0x4e38
    0x548d84c: '4889c7',                # mov rdi, rax
    # parent 0x2cde430: CLI value, copy, switch, two poller calls
    0x2cde52b: '488dbc2410040000',      # lea rdi, [rsp+0x410]
    0x2cde538: '83bc241004000010',      # cmp dword [rsp+0x410], 0x10
    0x2cde5f9: '0f10842410040000',      # movups xmm0, [rsp+0x410]
    0x2cde631: '410f1185c0000000',      # movups [r13+0xc0], xmm0
    0x2cde64b: '498d85c0000000',        # lea rax, [r13+0xc0]
    0x2cde652: '488b00',                # mov rax, [rax]
    0x2cde658: '4883e902',              # sub rcx, 2
    0x2cde65c: 'ba0c000000',            # mov edx, 12
    0x2cde6a2: '410f1085c8000000',      # movups xmm0, [r13+0xc8]
    0x2cde6aa: '410f118520020000',      # movups [r13+0x220], xmm0
    0x2cde6d0: '41c6854802000002',      # mov byte [r13+0x248], 2
    0x2cde6e7: '4d8db520020000',        # lea r14, [r13+0x220]
    0x2cde6ee: '4c89f7',                # mov rdi, r14
    0x2cdf539: '410f1085c8000000',      # movups xmm0, [r13+0xc8]
    0x2cdf541: '410f118520020000',      # movups [r13+0x220], xmm0
    0x2cdf567: '41c6854802000001',      # mov byte [r13+0x248], 1
    0x2cdf57e: '4d8da520020000',        # lea r12, [r13+0x220]
    0x2cdf585: '4c89e7',                # mov rdi, r12
    # 0x2b7b640: command name, error tag, conversion
    0x2b7b64c: '4889fb',                # mov rbx, rdi
    0x2b7b6be: '48b80100000000000080',  # movabs rax, 0x8000000000000001
    0x2b7b6f2: '48c70310000000',        # mov qword [rbx], 0x10
    0x2b7b732: '488dbc24a0020000',      # lea rdi, [rsp+0x2a0]
    0x2b7b74d: '488db424a0020000',      # lea rsi, [rsp+0x2a0]
    0x2b7b755: 'ba98000000',            # mov edx, 0x98
    0x2b7b75a: '4889df',                # mov rdi, rbx
    # 0x564cce0: matcher call and copy of its 0x78 bytes
    0x564ccf4: '4889fb',                # mov rbx, rdi
    0x564ce4d: '488d7c2420',            # lea rdi, [rsp+0x20]
    0x564ce5d: '837c242010',            # cmp dword [rsp+0x20], 0x10
    0x564ce92: '0f10442420',            # movups xmm0, [rsp+0x20]
    0x564ceb2: '0f1103',                # movups [rbx], xmm0
    # matcher: rbx = rdi; payload at +0x8; tags 2 and 3
    0x5654c01: '4889fb',                # mov rbx, rdi
    0x56550da: '488d7b08',              # lea rdi, [rbx+8]
    0x56550e4: '48c70302000000',        # mov qword [rbx], 2
    0x56551e5: '488d7b08',              # lea rdi, [rbx+8]
    0x56551ef: '48c70303000000',        # mov qword [rbx], 3
}
FIXED.update({
    0x2cde655: '4889c1',                # mov rcx, rax
    0x2cde661: '480f43d1',              # cmovae rdx, rcx
    0x2cde673: '48631491',              # movsxd rdx, [rcx+rdx*4]
    0x2cde677: '4801ca',                # add rdx, rcx
    0x2cde67a: 'ffe2',                  # jmp rdx
})
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x2aec025, b'\xff\x15', 6, SETTER_SLOT),
    (0x2aec3da, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2aec3ef, b'\xff\x15', 6, HANDOFF_SLOT),
    (0x2cb7645, b'\xff\x15', 6, SETTER_SLOT),
    (0x2cb79fa, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2cb7a0f, b'\xff\x15', 6, HANDOFF_SLOT),
    (0x5a6c07c, b'\x4c\x8b\x2d', 7, MEMCPY_SLOT),
    (0x5a6c0aa, b'\xe8', 5, CONSUMER),
    (0x548cecb, b'\x4c\x8b\x3d', 7, MEMCPY_SLOT),
    (0x548d834, b'\xff\x15', 6, ALLOC_SLOT),
    (0x548d852, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2cde533, b'\xe8', 5, CLI),
    (0x2cde540, b'\x0f\x84', 6, 0x2ce00c2),
    (0x2cde66c, b'\x48\x8d\x0d', 7, TABLE),
    (0x2cde6f4, b'\xe8', 5, POLLER),
    (0x2cdf58b, b'\xe8', 5, POLLER),
    (0x2b7b663, b'\x8b\x0d', 6, NAME[0] + 3),
    (0x2b7b66c, b'\x8b\x0d', 6, NAME[0]),
    (0x2b7b73f, b'\xff\x15', 6, CONVERT_SLOT),
    (0x2b7b75d, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x564ce57, b'\xff\x15', 6, MATCHER_SLOT),
    (0x56550de, b'\xff\x15', 6, READER_SLOT),
    (0x56551e9, b'\xff\x15', 6, READER_SLOT),
)
RELOCATIONS = {SETTER_SLOT: SETTER, HANDOFF_SLOT: HANDOFF, CONVERT_SLOT: CONVERT,
               MATCHER_SLOT: MATCHER, READER_SLOT: 0x564d390}
FRAMES = (0x2aeaef0, POLLER, HANDOFF, CONSUMER, PARENT, CLI, CONVERT, MATCHER)
CASES = {2: 0x2cde67c, 3: 0x2cdf519}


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
    _exact_int(ALLOC_SLOT, "alloc slot", 1 << 64, -(1 << 63))
    _exact_int(BLOCK_OFFSET, "block offset", 1 << 64, -(1 << 63))
    _exact_int(BOX_SIZE, "box size", 1 << 64, -(1 << 63))
    _exact_dict(CASES, "cases")
    _exact_pinned(CASES, "cases")
    _exact_int(CLI, "cli", 1 << 64, -(1 << 63))
    _exact_int(CONSUMER, "consumer", 1 << 64, -(1 << 63))
    _exact_int(CONVERT, "convert", 1 << 64, -(1 << 63))
    _exact_int(CONVERT_SLOT, "convert slot", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_tuple(FRAMES, "frames")
    _exact_pinned(FRAMES, "frames")
    _exact_int(HANDOFF, "handoff", 1 << 64, -(1 << 63))
    _exact_int(HANDOFF_SLOT, "handoff slot", 1 << 64, -(1 << 63))
    _exact_int(MATCHER, "matcher", 1 << 64, -(1 << 63))
    _exact_int(MATCHER_SLOT, "matcher slot", 1 << 64, -(1 << 63))
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 64, -(1 << 63))
    _exact_tuple(NAME, "name")
    _exact_pinned(NAME, "name")
    _exact_tuple(OPTION_OFFSETS, "option offsets")
    _exact_pinned(OPTION_OFFSETS, "option offsets")
    _exact_path(PACKET, "packet")
    _exact_int(PARENT, "parent", 1 << 64, -(1 << 63))
    _exact_int(POLLER, "poller", 1 << 64, -(1 << 63))
    _exact_int(READER_SLOT, "reader slot", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCATIONS, "relocations")
    _exact_pinned(RELOCATIONS, "relocations")
    _exact_int(RESULT_SIZE, "result size", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_int(SETTER, "setter", 1 << 64, -(1 << 63))
    _exact_int(SETTER_SLOT, "setter slot", 1 << 64, -(1 << 63))
    _exact_str(SHA256, "sha256")
    _exact_int(TABLE, "table", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")

def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def rip_target(data, va, prefix, length):
    _exact_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_bytes(prefix, "prefix")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    raw = read_va(data, va, length)
    if raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    return va + length + struct.unpack_from('<i', raw, len(prefix))[0]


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


def frame_of(fdes, va):
    _exact_fdes(fdes)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    for f in fdes:
        if f['start'] <= va < f['end']:
            return f['start'], f['end']
    raise ValueError(f'{va:#x} has no FDE')


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
            raise ValueError(f'instruction at {va:#x} changed')
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    if read_va(data, NAME[0], len(NAME[1])) != NAME[1]:
        raise ValueError('command name changed')

    frames = {hex(a): [hex(v) for v in frame_of(fdes, a)] for a in FRAMES}
    for a in FRAMES:
        if frame_of(fdes, a)[0] != a:
            raise ValueError(f'{a:#x} is not an FDE start')
    for va, _, _, _ in REFERENCES[:6] + REFERENCES[12:16]:
        frame_of(fdes, va)
    cases = {}
    for tag, expect in CASES.items():
        target = TABLE + struct.unpack('<i', read_va(data, TABLE + 4 * (tag - 2), 4))[0]
        if target != expect or frame_of(fdes, target)[0] != PARENT:
            raise ValueError('parent switch changed')
        cases[str(tag)] = hex(target)

    box = {name: hex(BLOCK_OFFSET + off) for name, off in zip(('first', 'second'), OPTION_OFFSETS)}
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'frames': frames,
        'result_path': {
            'setter_call': {'0x2aec025': 'rdi = state+0xb30', '0x2cb7645': 'rdi = state+0xb30'},
            'handoff': {
                '0x2aec3c2': 'r12 = state (0x2aec369); 0xb70 bytes from state+0xb30 to rsp+0x3e0; '
                             'slot %s -> %s, rsi = rsp+0x3e0' % (hex(HANDOFF_SLOT), hex(HANDOFF)),
                '0x2cb79e2': 'r12 = state (0x2cb7989); 0xb70 bytes from state+0xb30 to rsp+0x730; '
                             'slot %s -> %s, rsi = rsp+0x730' % (hex(HANDOFF_SLOT), hex(HANDOFF)),
            },
            'in_0x5a6bfb0': 'r14 = rsi; 0xb70 bytes to rsp+0x1240; call %s with rsi = rsp+0x1240' % hex(CONSUMER),
            'in_0x548ce30': 'r14 = rsi; 0xb70 bytes to rsp+0x7e0 (= block rsp+0x20 + %s); 0x1700-byte block to '
                            'rsp+0x1720; 0x4e38 bytes from rsp+0x1720 into a new allocation (returned)'
                            % hex(BLOCK_OFFSET),
            'setter_offsets_in_box': box,
        },
        'parent_0x2cde430': {
            'cli_value': 'call %s with rdi = rsp+0x410; tag 0x10 -> 0x2ce00c2' % hex(CLI),
            'copy': 'rsp+0x410..+0x450 -> +0xc0..+0x100',
            'switch': 'qword [+0xc0] - 2 (else 12) indexes %s' % hex(TABLE),
            'cases': cases,
            'per_case': '+0xc8..+0xf0 -> +0x220..+0x248; mode byte +0x248 = 2 (tag 2) or 1 (tag 3); '
                        'call %s with rdi = +0x220' % hex(POLLER),
        },
        'tag_origin': {
            '0x2b7b640': 'command name %r at %s; result 0x8000000000000001 -> [rbx] = 0x10; else slot %s -> %s '
                         'with rdi = rsp+0x2a0, then 0x98 bytes to rbx'
                         % (NAME[1].decode(), hex(NAME[0]), hex(CONVERT_SLOT), hex(CONVERT)),
            '0x564cce0': 'slot %s -> %s with rdi = rsp+0x20; tag 0x10 rejected; rsp+0x20.. -> rbx+0x0..'
                         % (hex(MATCHER_SLOT), hex(MATCHER)),
            'matcher': 'rbx = rdi (0x5654c01); reader slot %s with rdi = rbx+0x8; tag 2 (0x56550e4), tag 3 (0x56551ef)'
                       % hex(READER_SLOT),
        },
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
    print('box offsets', result['result_path']['setter_offsets_in_box'], 'cases', result['parent_0x2cde430']['cases'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
