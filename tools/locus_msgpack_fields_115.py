#!/usr/bin/env python3
"""Node #115: the 16 field arms of the MessagePack struct visitor 0x332c430.

Open PR #6585 showed that field 1 (`cls`) of the struct visitor 0x332c430
reads the clearinghouse list, and said that the struct is Locus only by
inference. This tool checks every arm of the visitor's field table:

1. The table 0x73da1c has 17 entries. Entries 0 to 15 are named fields;
   entry 16 skips the value through 0x31d5e50 (#6585).
2. Each named arm i first tests whether the field was already seen. If it
   was, it branches to a block that loads the 3-byte name at
   0x794e8a + 3*i and stores length 3 before the `duplicate field` error.
   So arm i is the field whose short key is name i of the block
   `ctx cls scl ftr ust chn pdl uaR blp qus ctr uac vlt hcm pmu msc`.
3. Fifteen arms call one decoder each (listed by address, not mapped). Only
   arm 1 passes a type name (`Clearinghouses`, #6585). Arm 14 (`pmu`)
   reads its value inline and has no call before its first branch.
4. The same function calls 0x2fc21d0 at 0x332dd91. That helper loads the
   record 0x6464530, whose relocated pointer is 0x794eba and whose length
   is 0x1d: the text `struct Locus with 16 elements` (#6093). The 48-byte
   name block ends right where that text starts, and #6097 showed the same
   block at 0x794e8a is the Locus field-name block. So the visitor's own
   expectation text names the struct Locus.

The tool only compares fixed bytes at fixed addresses, jump-table entries,
branch and call targets, RIP-relative references, relocations, function
starts from .eh_frame_hdr, and strings. The captured binary is not
executed. objdump and readelf are not started. Addresses are ELF virtual
addresses.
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
PACKET = ROOT / 'research/work-items/RE-008-locus-msgpack-fields-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

STRUCT = 0x332c430
FIELD_TABLE = 0x73da1c
NAMES = 0x794e8a
NAME_BLOCK = 'ctxclssclftrustchnpdluaRblpqusctruacvlthcmpmumsc'
LOCUS_TEXT = 'struct Locus with 16 elements'
LOCUS_RECORD = 0x6464530
LOCUS_TEXT_VA = 0x794eba
LENGTH_HELPER = 0x2fc21d0
SKIP = 0x31d5e50
KEY_READER_SLOT = 0x64e3db8
KEY_READER = 0x33de700

# index -> (arm, arm bytes up to and including the decoder call,
#           already-seen branch site, branch opcode, duplicate block,
#           decoder call site or None, decoder or None)
ARMS = {
    0: (0x332c7e9, '4883bc2488000000020f85a0380000488dbc24700c00004c89fe31d2e85654daff',
        0x332c7f2, '0f85', 0x3330098, 0x332c805, 0x30d1c60),
    1: (0x332d10f, '4c39ac24d80100000f85e92b0000b90e000000488dbc24700c00004c89fe'
        '488d158b524afde8a702c2ff',
        0x332d117, '0f85', 0x332fd06, 0x332d134, 0x2f4d3e0),
    2: (0x332cd7d, '83bc2410280000020f8595330000488dbc24700c00004c89fe31d2e8b386e8ff',
        0x332cd85, '0f85', 0x3330120, 0x332cd98, 0x31b5450),
    3: (0x332cf72, '4c39ac24e01a00000f8576330000488dbc24700c00004c89fe31d2e8de600600',
        0x332cf7a, '0f85', 0x33302f6, 0x332cf8d, 0x3393070),
    4: (0x332cb63, '4c39ac24200200000f850d380000488dbc24700c00004c89fe31d2e8ad32d8ff',
        0x332cb6b, '0f85', 0x333037e, 0x332cb7e, 0x30afe30),
    5: (0x332d17f, '807c240f040f8504330000488dbc24700c00004c89fee8868ac0ff',
        0x332d184, '0f85', 0x333048e, 0x332d195, 0x2f35c20),
    6: (0x332d201, '80bc2498000000020f8507330000488dbc24700c00004c89fee821154a00',
        0x332d209, '0f85', 0x3330516, 0x332d21a, 0x37ce740),
    7: (0x332d051, '498d450148398424e80000000f85a3330000410fb65724488dbc24700c0000'
        '4c89fee8f8d6faff',
        0x332d05d, '0f85', 0x3330406, 0x332d073, 0x32da770),
    8: (0x332d33a, '83bc2440180000020f859e2e0000488dbc24700c00004c89fe31d2e8d6c2fdff',
        0x332d342, '0f85', 0x33301e6, 0x332d355, 0x3309630),
    9: (0x332ccf0, '4883bc24a8000000000f852732000048c78424a800000000000000488dbc24'
        '700c00004c89fe31d2e8631ff3ff',
        0x332ccf9, '0f85', 0x332ff26, 0x332cd18, 0x325ec80),
    10: (0x332d245, '837c2458000f853e2b0000488dbc24700c00004c89fe31d2e8de44f7ff',
         0x332d24a, '0f85', 0x332fd8e, 0x332d25d, 0x32a1740),
    11: (0x332ca94, '4c39ac24d80400000f85cc370000488dbc24700c00004c89fe31d2e84c5bf6ff',
         0x332ca9c, '0f85', 0x333026e, 0x332caaf, 0x3292600),
    12: (0x332cc32, '498d450148398424b80100000f855a320000410fb65724488dbc24700c0000'
         '4c89fee8d77fe8ff',
         0x332cc3e, '0f85', 0x332fe9e, 0x332cc54, 0x31b4c30),
    13: (0x332d1bd, '80bc2490000000030f854b2c0000488dbc24700c00004c89fee8e5ddc0ff',
         0x332d1c5, '0f85', 0x332fe16, 0x332d1d6, 0x2f3afc0),
    14: (0x332ca3c, '4883bc24a0000000010f84c5350000',
         0x332ca45, '0f84', 0x3330010, None, None),
    15: (0x332ce86, '498d450148398424b00000000f85e62d000048898424b0000000488dbc24'
         '700c00004c89fe31d2e89e23f6ff',
         0x332ce92, '0f85', 0x332fc7e, 0x332cead, 0x328f250),
}
# duplicate block tail: mov [rsp+0x2f0],rax ; mov qword [rsp+0x2f8],3
DUP_TAIL = '48898424f002000048c78424f802000003'

PINS = {   # address -> (bytes, meaning)
    0x332ca10: ('488dbc24700c00004c89feba01000000e82b94eaff',
                'field 16 arm: skip through 0x31d5e50'),
    0x332c7b0: ('488dbc24f00200004c89feff15f7751b03',
                'struct visitor: key through slot 0x64e3db8'),
    0x332c7d1: ('0fb68424f1020000488d0d3c1241fd486304814801c8ffe0',
                'struct visitor: field index through table 0x73da1c'),
    0x332dd86: ('488db424701c00004889dfe83a44c9ff',
                'struct visitor: call 0x2fc21d0'),
    0x2fc2201: ('488d1528234a03', 'helper: lea record 0x6464530'),
}
# call / jump site -> (opcode bytes, instruction length, target)
JUMPS = {0x332ca20: ('e8', 5, SKIP), 0x332dd91: ('e8', 5, LENGTH_HELPER)}
# lea site -> (address, text or None)
LEAS = {0x332d12d: (0x7d23bf, 'Clearinghouses'),
        0x2fc2201: (LOCUS_RECORD, None)}
# relocated pointer -> target
RELOCS = {KEY_READER_SLOT: KEY_READER, LOCUS_RECORD: LOCUS_TEXT_VA}
# call site -> function that holds it (from .eh_frame_hdr)
HOLDERS = {0x332dd91: STRUCT, 0x332d134: STRUCT, 0x332ca20: STRUCT,
           0x332c805: STRUCT, 0x332ce92: STRUCT, 0x2fc2201: LENGTH_HELPER}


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



def _exact_tables():
    _exact_dict(ARMS, "arms")
    _exact_pinned(ARMS, "arms")
    _exact_str(DUP_TAIL, "dup tail")
    _exact_int(FIELD_TABLE, "field table", 1 << 64, -(1 << 63))
    _exact_dict(HOLDERS, "holders")
    _exact_pinned(HOLDERS, "holders")
    _exact_dict(JUMPS, "jumps")
    _exact_pinned(JUMPS, "jumps")
    _exact_int(KEY_READER, "key reader", 1 << 64, -(1 << 63))
    _exact_int(KEY_READER_SLOT, "key reader slot", 1 << 64, -(1 << 63))
    _exact_dict(LEAS, "leas")
    _exact_pinned(LEAS, "leas")
    _exact_int(LENGTH_HELPER, "length helper", 1 << 64, -(1 << 63))
    _exact_int(LOCUS_RECORD, "locus record", 1 << 64, -(1 << 63))
    _exact_str(LOCUS_TEXT, "locus text")
    _exact_int(LOCUS_TEXT_VA, "locus text va", 1 << 64, -(1 << 63))
    _exact_int(NAMES, "names", 1 << 64, -(1 << 63))
    _exact_str(NAME_BLOCK, "name block")
    _exact_path(PACKET, "packet")
    _exact_dict(PINS, "pins")
    _exact_pinned(PINS, "pins")
    _exact_str(RELATIVE, "relative")
    _exact_dict(RELOCS, "relocs")
    _exact_pinned(RELOCS, "relocs")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_int(SKIP, "skip", 1 << 64, -(1 << 63))
    _exact_int(STRUCT, "struct", 1 << 64, -(1 << 63))
    _exact_path(TARGET, "target")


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
    if length not in (2, 5, 6, 7):
        raise ValueError("length must be exact")
    _exact_tables()
    width = 1 if length == 2 else 4
    fmt = '<b' if width == 1 else '<i'
    return va + length + struct.unpack(fmt, read_va(data, va + length - width, width))[0]


def table_entry(data, table, index):
    _exact_data(data)
    _exact_int(table, "table")
    _exact_int(index, "index", 100000)
    _exact_tables()
    return table + struct.unpack('<i', read_va(data, table + 4 * index, 4))[0]


def pin_check(data):
    _exact_data(data)
    _exact_tables()
    for va, (want, meaning) in PINS.items():
        raw = bytes.fromhex(want)
        if read_va(data, va, len(raw)) != raw:
            raise ValueError(f'instruction bytes changed at {va:#x} ({meaning})')


def branch(data, site, op, length, target):
    _exact_data(data)
    _exact_int(site, "site")
    _exact_hex_text(op, "opcode")
    _exact_int(length, "length", 64)
    _exact_int(target, "target")
    _exact_tables()
    if read_va(data, site, len(op) // 2) != bytes.fromhex(op) or rel_target(data, site, length) != target:
        raise ValueError(f'branch at {site:#x} is not to {target:#x}')


def names(data):
    _exact_data(data)
    _exact_tables()
    got = read_va(data, NAMES, len(NAME_BLOCK))
    if got != NAME_BLOCK.encode():
        raise ValueError(f'name block at {NAMES:#x} is {got!r}')
    return [NAME_BLOCK[i:i + 3] for i in range(0, len(NAME_BLOCK), 3)]


def arms(data, keys):
    _exact_data(data)
    _exact_list(keys, "keys")
    if len(keys) != 16 or any(type(k) is not str for k in keys):
        raise ValueError("keys must be exact field names")
    _exact_tables()
    out = []
    for index, (arm, raw, site, op, dup, call, decoder) in sorted(ARMS.items()):
        got = table_entry(data, FIELD_TABLE, index)
        if got != arm:
            raise ValueError(f'table {FIELD_TABLE:#x} entry {index} is {got:#x}, not {arm:#x}')
        if read_va(data, arm, len(bytes.fromhex(raw))) != bytes.fromhex(raw):
            raise ValueError(f'instruction bytes changed at {arm:#x} (field {index} arm)')
        branch(data, site, op, 6, dup)
        name_va = NAMES + 3 * index
        if read_va(data, dup, 3) != bytes.fromhex('488d05') or rel_target(data, dup, 7) != name_va:
            raise ValueError(f'duplicate block {dup:#x} does not load name {index} at {name_va:#x}')
        if read_va(data, dup + 7, len(DUP_TAIL) // 2) != bytes.fromhex(DUP_TAIL):
            raise ValueError(f'duplicate block {dup:#x} does not store length 3')
        row = {'index': index, 'key': keys[index], 'arm': hex(arm),
               'duplicate_block': hex(dup), 'name_at': hex(name_va)}
        if call is not None:
            branch(data, call, 'e8', 5, decoder)
            row['decoder'] = hex(decoder)
        else:
            row['decoder'] = None
        out.append(row)
    if table_entry(data, FIELD_TABLE, 16) != 0x332ca10:
        raise ValueError(f'table {FIELD_TABLE:#x} entry 16 is not the skip arm')
    return out


def jumps(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (op, length, target) in JUMPS.items():
        branch(data, site, op, length, target)
        out[hex(site)] = hex(target)
    return out


def leas(data):
    _exact_data(data)
    _exact_tables()
    out = {}
    for site, (addr, text) in LEAS.items():
        if read_va(data, site, 3)[1:2] != b'\x8d' or rel_target(data, site, 7) != addr:
            raise ValueError(f'lea at {site:#x} is not to {addr:#x}')
        if text is not None and read_va(data, addr, len(text)) != text.encode():
            raise ValueError(f'string at {addr:#x} is not {text!r}')
        out[hex(site)] = {'address': hex(addr), 'text': text}
    return out


def relocations(data):
    _exact_data(data)
    _exact_tables()
    secs = [s for s in sections(data) if s['name'] == '.rela.dyn' and s['type'] == 4]
    if len(secs) != 1 or secs[0]['size'] % 24:
        raise ValueError('unsupported dynamic relocation section')
    body = data[secs[0]['offset']:secs[0]['offset'] + secs[0]['size']]
    found = {}
    for off, info, addend in struct.iter_unpack('<QQq', body):
        if off in RELOCS:
            if off in found or info != 8:
                raise ValueError(f'ambiguous or non-relative relocation at {off:#x}')
            found[off] = addend
    out = {}
    for off, target in RELOCS.items():
        if found.get(off) != target:
            raise ValueError(f'relocation at {off:#x} is not to {target:#x}')
        out[hex(off)] = hex(target)
    return out


def locus_record(data):
    _exact_data(data)
    _exact_tables()
    length = struct.unpack('<Q', read_va(data, LOCUS_RECORD + 8, 8))[0]
    if length != len(LOCUS_TEXT):
        raise ValueError(f'record {LOCUS_RECORD:#x} length is {length:#x}, not {len(LOCUS_TEXT):#x}')
    if read_va(data, LOCUS_TEXT_VA, length) != LOCUS_TEXT.encode():
        raise ValueError(f'string at {LOCUS_TEXT_VA:#x} is not {LOCUS_TEXT!r}')
    if NAMES + len(NAME_BLOCK) != LOCUS_TEXT_VA:
        raise ValueError('name block does not end where the Locus text starts')
    return {'record': hex(LOCUS_RECORD), 'text_at': hex(LOCUS_TEXT_VA),
            'length': hex(length), 'text': LOCUS_TEXT}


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
    keys = names(data)
    return {
        'target': {'path': RELATIVE, 'sha256': SHA256},
        'struct_visitor': hex(STRUCT),
        'field_table': hex(FIELD_TABLE),
        'fields': arms(data, keys),
        'skip_arm': {'index': 16, 'arm': '0x332ca10', 'calls': hex(SKIP)},
        'locus_expectation': locus_record(data),
        'branches': jumps(data),
        'leas': leas(data),
        'relocations': relocations(data),
        'holders': holders(data),
        'struct_is_locus': 'proven: the visitor calls 0x2fc21d0, which loads the '
                           "'struct Locus with 16 elements' record",
        'decoders_mapped': False,
        'key_reader_mapped': False,
        'links': {'cls_path': '#6585', 'locus_record': '#6093', 'locus_names': '#6097'},
        'pins': len(PINS) + len(ARMS),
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
    print(f"pins={result['pins']} fields={len(result['fields'])} "
          f"struct={result['locus_expectation']['text']!r}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
