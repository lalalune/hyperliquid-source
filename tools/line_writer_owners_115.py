#!/usr/bin/env python3
"""Bind the owners of node #115 daily line writers (eighth stage).

Continues the line writer packets. The seventh stage found the daily writer
constructor 0x1546700 (slot 0x64e0f98, 32 calls) and the hourly constructor
0x1546000 (slot 0x64e0fa0, 27 calls). This tool binds, for each of the 32
daily calls:

1. the name argument: a static string (`lea rsi, [rip+x]` and `mov edx, n`
   just before the call) or a value passed in a register (built at run time);
2. the output buffer (`lea rdi, [rsp+d]` or `mov rdi, rbx`);
3. whether the next call is the hourly constructor with that buffer as its
   second argument, and whether a `mov byte [rsp+d+0xaa], 1` follows it.

It also binds that the hourly constructor takes the writer in rsi and
stores the date at +0x98 and 1 at +0xa8 of that input writer, and maps the
writer move in the two mixed functions 0x2af45f0 and 0x2cc1120: the hourly
`mempool_txs` writer is split into its first qword and a 0xa8-byte tail and
rebuilt at +0x18 of a stack struct that is passed to 0x5a81ed0 (slot
0x64e74d8).

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-line-writer-owners-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

DAILY_SLOT, DAILY = 0x64e0f98, 0x1546700
HOURLY_SLOT, HOURLY = 0x64e0fa0, 0x1546000
CONSUMER_SLOT, CONSUMER = 0x64e74d8, 0x5a81ed0
MEMCPY_SLOT = 0x64df508
FLUSH_BYTE = 0xaa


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
    _exact_int(CONSUMER, "consumer", 1 << 64, -(1 << 63))
    _exact_int(CONSUMER_SLOT, "consumer slot", 1 << 64, -(1 << 63))
    _exact_int(DAILY, "daily", 1 << 64, -(1 << 63))
    _exact_int(DAILY_SLOT, "daily slot", 1 << 64, -(1 << 63))
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(FLUSH_BYTE, "flush byte", 1 << 64, -(1 << 63))
    _exact_int(HOURLY, "hourly", 1 << 64, -(1 << 63))
    _exact_int(HOURLY_SLOT, "hourly slot", 1 << 64, -(1 << 63))
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 64, -(1 << 63))
    _exact_dict(MOVES, "moves")
    _exact_pinned(MOVES, "moves")
    _exact_path(PACKET, "packet")
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")


def read_va(data, va, size):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_int(size, "size")
    _exact_tables()
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    return data[off:off + size]


def fixed(data, va, expect):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_hex_text(expect, "expected")
    _exact_tables()
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def rip_target(data, va, prefix, length):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_bytes(prefix, "prefix")
    _exact_int(length, "length", 64)
    _exact_tables()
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


def text(data):
    _exact_data(data)
    _exact_tables()
    sec = next(s for s in sections(data) if s['name'] == '.text')
    return sec['address'], data[sec['offset']:sec['offset'] + sec['size']]


def slot_calls(data, slot):
    _exact_data(data)
    _exact_int(slot, "slot")
    _exact_tables()
    base, code = text(data)
    out = []
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        if i + 6 <= len(code) and base + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == slot:
            out.append(base + i)
    return out




def _disp(raw, at, width):
    _exact_bytes(raw, "raw")
    _exact_int(at, "offset")
    _exact_int(width, "width", 8)
    if width not in (1, 4):
        raise ValueError("width must be exact")
    _exact_tables()
    return struct.unpack_from('<b' if width == 1 else '<i', raw, at)[0]


def decode(raw):
    """Decode one of the argument-setting shapes at the start of raw; return (kind, value, length) or None."""
    _exact_bytes(raw, "raw")
    _exact_tables()
    b = raw
    if b[:3] == b'\x48\x8d\x35':
        return 'name_rip', _disp(b, 3, 4), 7
    if b[:1] == b'\xba':
        return 'len', struct.unpack_from('<I', b, 1)[0], 5
    for reg, m8, m32 in (('rdi', 0x7c, 0xbc), ('rsi', 0x74, 0xb4)):
        if b[:2] == b'\x48\x8d' and b[2] == m8 and b[3] == 0x24:
            return reg, 'rsp+%#x' % _disp(b, 4, 1), 5
        if b[:2] == b'\x48\x8d' and b[2] == m32 and b[3] == 0x24:
            return reg, 'rsp+%#x' % _disp(b, 4, 4), 8
    if b[0] in (0x48, 0x4c) and b[1] == 0x8d and b[2] & 0xc7 in (0x44, 0x84) and b[3] == 0x24:
        width = 1 if b[2] & 0xc0 == 0x40 else 4
        return 'other', None, 4 + width
    if b[:3] == b'\x48\x89\xdf':
        return 'rdi', 'rbx', 3
    if b[:3] == b'\x48\x89\xe7':
        return 'rdi', 'rsp+0x0', 3
    if b[:3] == b'\x48\x89\xde':
        return 'rsi', 'rbx', 3
    if b[0] in (0x48, 0x4c) and b[1] == 0x89 and b[2] & 0xc7 == 0xc6:
        return 'name_reg', ((b[2] >> 3) & 7) | ((b[0] & 4) << 1), 3
    if b[:3] == b'\x48\x8b\x54' and b[3] == 0x24:
        return 'len_stack', 'rsp+%#x' % _disp(b, 4, 1), 5
    if b[:3] == b'\x48\x8b\x94' and b[3] == 0x24:
        return 'len_stack', 'rsp+%#x' % _disp(b, 4, 4), 8
    return None


def args_before(data, call):
    """Walk back over up to four decodable instructions that end at the call."""
    _exact_data(data)
    _exact_int(call, "call")
    _exact_tables()
    found, end = {}, call
    for _ in range(4):
        hit = None
        for length in (3, 5, 7, 8):
            raw = read_va(data, end - length, 8)
            got = decode(raw)
            if got and got[2] == length:
                hit = got
                break
        if hit is None:
            break
        kind, value, length = hit
        if kind == 'name_rip':
            value = end + value
        found.setdefault(kind, value)
        end -= length
    return found


def args_after(data, start, limit=3):
    """Decode up to `limit` instructions forward; return (args, address of the first undecoded byte)."""
    _exact_data(data)
    _exact_int(start, "start")
    _exact_int(limit, "limit", 1000)
    _exact_tables()
    found, pos = {}, start
    for _ in range(limit):
        got = decode(read_va(data, pos, 8))
        if got is None or got[0] not in ('rdi', 'rsi'):
            break
        found.setdefault(got[0], got[1])
        pos += got[2]
    return found, pos


def slot_call_at(data, va, slot):
    _exact_data(data)
    _exact_int(va, "address")
    _exact_int(slot, "slot")
    _exact_tables()
    raw = read_va(data, va, 6)
    return raw[:2] == b'\xff\x15' and va + 6 + struct.unpack_from('<i', raw, 2)[0] == slot


def site(data, call):
    _exact_data(data)
    _exact_int(call, "call")
    _exact_tables()
    before = args_before(data, call)
    if 'name_rip' in before and 'len' in before:
        name = read_va(data, before['name_rip'], before['len']).decode()
        kind = 'static'
    elif 'name_reg' in before:
        name, kind = None, 'register'
    else:
        raise ValueError(f'daily call {call:#x}: name argument not decoded')
    out = before.get('rdi')
    if out is None:
        raise ValueError(f'daily call {call:#x}: output buffer not decoded')
    after, pos = args_after(data, call + 6)
    row = {'call': hex(call), 'name_kind': kind, 'name': name, 'out': out, 'hourly': None}
    if kind == 'static':
        row['name_at'] = hex(before['name_rip'])
    if slot_call_at(data, pos, HOURLY_SLOT):
        if after.get('rsi') != out:
            raise ValueError(f'hourly call {pos:#x} does not take the daily writer')
        hourly = {'call': hex(pos), 'out': after.get('rdi'), 'flush_byte_set': False}
        raw = read_va(data, pos + 6, 8)
        if raw[:3] == b'\xc6\x84\x24' and raw[7] == 1 and hourly['out'] and hourly['out'].startswith('rsp+'):
            if _disp(raw, 3, 4) == int(hourly['out'][4:], 16) + FLUSH_BYTE:
                hourly['flush_byte_set'] = True
        row['hourly'] = hourly
    return row


FIXED = {
    # hourly constructor: rbx = rsi (the daily writer); date and hourly byte stored into it
    0x1546011: '4889f3',                # mov rbx, rsi
    0x154603f: '4489bb98000000',        # mov [rbx+0x98], r15d
    0x1546046: 'c683a800000001',        # mov byte [rbx+0xa8], 1
    # 0x2af45f0: hourly mempool_txs writer at rsp+0x150 -> struct rsp+0x640 +0x18
    0x2af5a02: 'c68424fa01000001',      # mov byte [rsp+0x1fa], 1   (+0xaa)
    0x2af5a0a: '4c8bbc2450010000',      # mov r15, [rsp+0x150]      (first qword)
    0x2af5a12: '488db42458010000',      # lea rsi, [rsp+0x158]
    0x2af5a1a: '488dbc2420090000',      # lea rdi, [rsp+0x920]
    0x2af5a22: 'baa8000000',            # mov edx, 0xa8             (tail)
    0x2af5aa0: '4c89bc2458060000',      # mov [rsp+0x658], r15
    0x2af5aa8: '488dbc2460060000',      # lea rdi, [rsp+0x660]
    0x2af5ab0: '488db42420090000',      # lea rsi, [rsp+0x920]
    0x2af5ab8: 'baa8000000',            # mov edx, 0xa8
    0x2af5aee: '488dbc2440060000',      # lea rdi, [rsp+0x640]      (struct)
    # 0x2cc1120: hourly mempool_txs writer at rsp+0x16b0 -> struct rsp+0x7d0 +0x18
    0x2cc271f: 'c684245a17000001',      # mov byte [rsp+0x175a], 1  (+0xaa)
    0x2cc2727: '4c8bbc24b0160000',      # mov r15, [rsp+0x16b0]
    0x2cc272f: '488db424b8160000',      # lea rsi, [rsp+0x16b8]
    0x2cc2737: '488dbc2440140000',      # lea rdi, [rsp+0x1440]
    0x2cc273f: 'baa8000000',            # mov edx, 0xa8
    0x2cc27c3: '4c89bc24e8070000',      # mov [rsp+0x7e8], r15
    0x2cc27cb: '488dbc24f0070000',      # lea rdi, [rsp+0x7f0]
    0x2cc27d3: '488db42440140000',      # lea rsi, [rsp+0x1440]
    0x2cc27db: 'baa8000000',            # mov edx, 0xa8
    0x2cc280a: '488dbc24d0070000',      # lea rdi, [rsp+0x7d0]      (struct)
}
REFERENCES = (
    (0x2af5a27, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2af5abd, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2af5b03, b'\xff\x15', 6, CONSUMER_SLOT),
    (0x2cc2744, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2cc27e0, b'\xff\x15', 6, MEMCPY_SLOT),
    (0x2cc281f, b'\xff\x15', 6, CONSUMER_SLOT),
)
MOVES = {
    '0x2af45f0': {'hourly_writer': 'rsp+0x150', 'struct': 'rsp+0x640', 'writer_at': '+0x18',
                  'via': 'first qword in r15; 0xa8 tail through rsp+0x920', 'consumer_call': '0x2af5b03'},
    '0x2cc1120': {'hourly_writer': 'rsp+0x16b0', 'struct': 'rsp+0x7d0', 'writer_at': '+0x18',
                  'via': 'first qword in r15; 0xa8 tail through rsp+0x1440', 'consumer_call': '0x2cc281f'},
}


def bind(data):
    _exact_data(data)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in ((DAILY_SLOT, DAILY), (HOURLY_SLOT, HOURLY), (CONSUMER_SLOT, CONSUMER)):
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')

    daily = slot_calls(data, DAILY_SLOT)
    hourly = slot_calls(data, HOURLY_SLOT)
    rows = [site(data, call) for call in daily]
    paired = sorted(int(r['hourly']['call'], 16) for r in rows if r['hourly'])
    if paired != hourly:
        raise ValueError('an hourly call does not follow a daily call')
    moves = {k: dict(v) for k, v in MOVES.items()}
    for move in moves.values():
        row = next(r for r in rows if r['hourly'] and r['hourly']['out'] == move['hourly_writer']
                   and r['name'] == 'mempool_txs' and r['hourly']['flush_byte_set'])
        move['daily_call'] = row['call']
    static = [r for r in rows if r['name_kind'] == 'static']
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'daily_calls': len(daily),
        'hourly_calls': len(hourly),
        'static_names': len(static),
        'register_names': len(rows) - len(static),
        'hourly_after_daily': len(paired),
        'flush_byte_set_after_hourly': sum(1 for r in rows if r['hourly'] and r['hourly']['flush_byte_set']),
        'hourly_constructor': 'rbx = rsi (input writer) at 0x1546011; [rbx+0x98] = date at 0x154603f; '
                              '[rbx+0xa8] = 1 at 0x1546046',
        'sites': rows,
        'mixed_function_moves': moves,
        'consumer': '%s -> %s (not mapped)' % (hex(CONSUMER_SLOT), hex(CONSUMER)),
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
    print(f"daily={result['daily_calls']} static={result['static_names']} hourly={result['hourly_after_daily']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
