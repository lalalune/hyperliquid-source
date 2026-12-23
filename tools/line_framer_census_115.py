#!/usr/bin/env python3
"""Census the node #115 callers of the line writer 0x14c37f0 by framing (stage 79).

Continues the hourly line framing packet (stage 78, open PR #6077), which
split the 96 functions that call the line writer 0x14c37f0 into 21 that call
the time writer 0x4fcd860, 39 that store '[' (c6 00 5b) without it, and 36
that do neither. This tool binds what the 39 bracket framers call first after
their '[' store:

1. 29 call 0x2506050 and 4 call 0x4779470. Both are quoted time writers with
   the same shape as 0x4fcd860: '"', core::fmt::write (slot 0x64df6f0) with a
   Display function, '"'. Their Display functions 0x26a1370 and 0x4783120
   call the date slot 0x64e1158, write 'T' (mov esi, 0x54) and tail-jump to
   the time slot 0x64e1160, the same three steps as 0x57a6f10 from stage 78;
2. the other 6 start with a non-time value: 0x4e2d7f0 (x2, stores "0x" as
   0x7830, hex), 0x3d3f240 and 0x3d40850 (hex digit table 0x455d40),
   0x50fc010 (decimal u64, #6036) and 0x50a3510 (string escaper, #6036);
3. writer names: only 0x50e50b0 reaches a static writer name
   (visor_abci_states) within two call levels in this census.

The captured binary is not executed. objdump and readelf are not started.

Every identity fact is read through one validated reader: call/lea indexes
only over an exact in-range text window with in-range targets, FDE records
as exact extents whose containment of a looked-up site is unambiguous,
ancestor/name walks over exact site lists and frame shapes, exactly one
file-backed .rodata, a census in which every line-writer site is framed
exactly once and every timed/bracket row really stores '[' before its
first value call, and one exact packet identity (strict JSON, canonical
hex, recorded totals) that --check compares without overwriting.
"""
import argparse
import bisect
import json
import re
import struct
from collections import Counter
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import fixed, read_va, rip_target, text


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-line-framer-census-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LINE_WRITER = 0x14c37f0
TIME_WRITER = 0x4fcd860
TWIN_A = 0x2506050
TWIN_B = 0x4779470
DISPLAY_78 = 0x57a6f10
DISPLAY_A = 0x26a1370
DISPLAY_B = 0x4783120
FMT_SLOT = 0x64df6f0
DATE_SLOT = 0x64e1158
TIME_SLOT = 0x64e1160
HEX_TABLE = 0x455d40
VISOR_FRAMER = 0x50e50b0
HASHES_FRAMER = 0x50e5fc0
QUORUM_FRAMER = 0x50e6fe0
FIRST_VALUE = {
    TWIN_A: 'quoted time (twin of 0x4fcd860, Display 0x26a1370)',
    TWIN_B: 'quoted time (twin of 0x4fcd860, Display 0x4783120)',
    0x4e2d7f0: 'hex with "0x" prefix (mov word 0x7830)',
    0x3d3f240: 'hex (digit table 0x455d40)',
    0x3d40850: 'hex (digit table 0x455d40)',
    0x50fc010: 'decimal u64 (#6036)',
    0x50a3510: 'escaped string (#6036)',
}

FIXED = {
    # twin A 0x2506050: quote, fmt::write(Display 0x26a1370), quote
    0x2506079: 'c6043022',
    0x25060dc: 'c6043022',
    # twin B 0x4779470
    0x47794ad: 'c6043022',
    # Display A / B: 'T' between date and time
    0x26a1394: 'be54000000',
    0x4783144: 'be54000000',
    # hex writers
    0x4e2d811: '66c744240630 78'.replace(' ', ''),
}
REFERENCES = (
    # (va, prefix, length, target)
    (0x25060a0, b'\x48\x8d\x05', 7, DISPLAY_A),
    (0x25060c2, b'\xff\x15', 6, FMT_SLOT),
    (0x47794d4, b'\x48\x8d\x05', 7, DISPLAY_B),
    (0x47794f6, b'\xff\x15', 6, FMT_SLOT),
    (0x26a1383, b'\xff\x15', 6, DATE_SLOT),
    (0x26a13bb, b'\xff\x25', 6, TIME_SLOT),
    (0x4783133, b'\xff\x15', 6, DATE_SLOT),
    (0x478316b, b'\xff\x25', 6, TIME_SLOT),
    (0x57a6f23, b'\xff\x15', 6, DATE_SLOT),
    (0x57a6f5b, b'\xff\x25', 6, TIME_SLOT),
    (0x3d3f283, b'\x48\x8d\x0d', 7, HEX_TABLE),
    (0x3d4089d, b'\x48\x8d\x05', 7, HEX_TABLE),
)
WRITER_NAMES = (
    'mempool_txs', 'tcp_traffic', 'tcp_lz4_stats', 'evm_block_and_receipts',
    'dex_user_clearinghouse_states', 'visor_abci_states', 'abci_digest_quorum',
    'abci_hashes', 'validator_latency_ema', 'node_trades', 'node_fills',
    'node_order_statuses', 'system_and_core_writer_actions', 'misc_events',
)

# The recorded census identity for the pinned binary (packet totals).
RECORDED_CALL_SITES = 96
RECORDED_FUNCTIONS = 96
RECORDED_CLASSES = {'bare': 36, 'bracket_other': 6, 'time_writer': 21, 'twin_time': 33}
RECORDED_FIRST = {'0x2506050': 29, '0x4779470': 4, '0x3d3f240': 1, '0x3d40850': 1,
                  '0x4e2d7f0': 2, '0x50a3510': 1, '0x50fc010': 1}
RECORDED_TIED = {'0x50e50b0': ['visor_abci_states']}
CALL_PATH_WRITERS = {
    hex(HASHES_FRAMER): 'abci_hashes (#6034, by call path)',
    hex(QUORUM_FRAMER): 'abci_digest_quorum (#6033, by call path)',
}
TWIN_TIME_WRITERS = {
    hex(TWIN_A): "'\"' (0x2506079), core::fmt::write slot 0x64df6f0 (0x25060c2) with Display 0x26a1370, '\"' (0x25060dc)",
    hex(TWIN_B): "'\"' (0x47794ad), core::fmt::write slot 0x64df6f0 (0x47794f6) with Display 0x4783120",
}
_VA_LIMIT = 1 << 64
_HEX_RE = re.compile(r'0x(?:0|[1-9a-f][0-9a-f]*)\Z')


def _va(value, name):
    _require_fields('_VA_LIMIT')
    if type(value) is not int or not 0 <= value < _VA_LIMIT:
        raise ValueError('%s requires an exact in-range int va' % name)
    return value


def _window(base, code, name):
    _require_fields('_VA_LIMIT', '_va')
    _va(base, name + ' base')
    if type(code) is not bytes:
        raise ValueError('%s requires exact bytes code' % name)
    if base + len(code) > _VA_LIMIT:
        raise ValueError('%s window overruns the address space' % name)
    return base, code


def _frame_shape(frame, name):
    _require_fields('_VA_LIMIT')
    if (type(frame) is not tuple or len(frame) != 2
            or type(frame[0]) is not int or type(frame[1]) is not int
            or not 0 <= frame[0] < frame[1] <= _VA_LIMIT):
        raise ValueError('%s requires an exact (start, end) frame' % name)
    return frame


def _site_list(sites, name):
    _require_fields('_va')
    if type(sites) is not list:
        raise ValueError('%s requires an exact list of sites' % name)
    for site in sites:
        _va(site, name + ' site')
    return sites


def _candidate(target, name, byte_scan):
    # A full-text byte pattern can start inside a different instruction.
    # For example, #115 0x25ef2c7 is the ModR/M byte of a cmovne.
    # A displacement read at that byte cannot denote a negative ELF VA.
    # Keep standalone validation strict and never index a wrapped address.
    _require_fields('_VA_LIMIT', '_va')
    if byte_scan is True and not 0 <= target < _VA_LIMIT:
        return False
    _va(target, name)
    return True


def index_calls(base, code, *, byte_scan=False):
    _require_fields('_candidate', '_window', 're', 'struct')
    _window(base, code, 'call index')
    calls = {}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            target = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if _candidate(target, 'call target', byte_scan):
                calls.setdefault(target, []).append(base + i)
    return calls


def index_leas(base, code, *, byte_scan=False):
    _require_fields('_candidate', '_window', 're', 'struct')
    _window(base, code, 'lea index')
    leas = {}
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code):
            target = base + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            if _candidate(target, 'lea target', byte_scan):
                leas.setdefault(target, []).append(base + i)
    return leas


def _exact_field(record, name):
    # A modelled field must be stored under its exact name: a
    # str-subclass key hash-equal to the field name in the fde
    # record was read through dict lookup as if it were the
    # documented field. Read the exact stored key at the same
    # arm that reads the field, so fields an arm never reaches
    # stay unread; exact records behave the same.
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise ValueError('fde record is missing field %r' % name)


def frame_finder(fdes):
    _require_fields('_VA_LIMIT', '_exact_field', '_va', 'bisect')
    if type(fdes) is not list or not fdes:
        raise ValueError('frame finder requires a non-empty exact list of FDEs')
    extents = []
    for f in fdes:
        if type(f) is not dict:
            raise ValueError('fde records must be exact dicts with start and end')
        start, end = _exact_field(f, 'start'), _exact_field(f, 'end')
        if (type(start) is not int or type(end) is not int
                or not 0 <= start <= end <= _VA_LIMIT):
            raise ValueError('fde extents must be exact in-range ints with start <= end')
        extents.append((start, end))
    ordered = sorted(set(extents))
    starts = [start for start, _ in ordered]
    # For each prefix, the widest extent end for the two distinct starts
    # reaching furthest. A va is contained by a frame iff one of those
    # ends passes it, and by two different functions iff both do; any
    # other containing extent is shadowed by those two. This keeps the
    # ambiguity check O(log n) however the extents overlap.
    tops = []
    best = []
    for start, end in ordered:
        merged = {}
        for top_end, top_start in best:
            merged[top_start] = max(merged.get(top_start, 0), top_end)
        merged[start] = max(merged.get(start, 0), end)
        best = sorted(((e, s) for s, e in merged.items()), reverse=True)[:2]
        tops.append(tuple(best))

    def find(va):
        _va(va, 'frame lookup')
        i = bisect.bisect_right(starts, va) - 1
        if i < 0:
            return None
        hits = [(start, end) for end, start in tops[i] if va < end]
        if not hits:
            return None
        # Duplicate extents for one start are one function identity (the
        # widest extent, as the old bisect picked); containment by frames
        # with different starts is ambiguous and must not be attributed.
        if len(hits) != 1:
            raise ValueError('va %#x is contained by overlapping frames' % va)
        return hits[0]
    return find


def calls_in(base, code, lo, hi, *, byte_scan=False):
    _require_fields('_candidate', '_va', '_window', 're', 'struct')
    _window(base, code, 'call census')
    _va(lo, 'call census lo')
    if type(hi) is not int or not base <= lo <= hi <= base + len(code):
        raise ValueError('call census bounds must lie inside the code window')
    body = code[lo - base:hi - base]
    out = []
    for m in re.finditer(rb'\xe8', body):
        k = m.start()
        if k + 5 <= len(body):
            target = lo + k + 5 + struct.unpack_from('<i', body, k + 1)[0]
            if _candidate(target, 'call target', byte_scan):
                out.append((lo + k, target))
    return out


def display_steps(data, va):
    _require_fields('_VA_LIMIT', '_va', 'read_va', 'rip_target')
    if type(data) is not bytes:
        raise ValueError('display check requires exact bytes data')
    _va(va, 'display')
    if va + 0x60 > _VA_LIMIT:
        raise ValueError('display window overruns the address space')
    """Date slot call, 'T', time slot tail-jump: the 0x57a6f10 shape."""
    raw = read_va(data, va, 0x60)
    if type(raw) is not bytes or len(raw) != 0x60:
        raise ValueError(f'display {va:#x} changed')
    if raw[0x13:0x15] != b'\xff\x15' or raw[0x24:0x29] != b'\xbe\x54\x00\x00\x00' or raw[0x4b:0x4d] != b'\xff\x25':
        raise ValueError(f'display {va:#x} changed')
    date = rip_target(data, va + 0x13, b'\xff\x15', 6)
    time = rip_target(data, va + 0x4b, b'\xff\x25', 6)
    _va(date, 'display date slot')
    _va(time, 'display time slot')
    return date, time


def name_functions(data, leas, find):
    _require_fields('WRITER_NAMES', '_VA_LIMIT', '_frame_shape', '_site_list', 're', 'sections')
    if type(data) is not bytes or type(leas) is not dict or not callable(find):
        raise ValueError('name census requires exact bytes data, dict leas and a finder')
    if len(set(WRITER_NAMES)) != len(WRITER_NAMES):
        raise ValueError('writer name table has duplicates')
    secs = sections(data)
    if type(secs) is not list:
        raise ValueError('name census requires an exact section list')
    rodatas = [s for s in secs if type(s) is dict and s.get('name') == '.rodata']
    if len(rodatas) != 1:
        raise ValueError('expected exactly one .rodata section')
    ro = rodatas[0]
    for key in ('offset', 'size', 'address'):
        if key not in ro or type(ro[key]) is not int or ro[key] < 0:
            raise ValueError('.rodata %s must be an exact non-negative int' % key)
    if 'type' in ro and ro['type'] != 1:
        raise ValueError('.rodata section is not PROGBITS')
    if 'flags' in ro and (type(ro['flags']) is not int or not ro['flags'] & 2):
        raise ValueError('.rodata section is not allocated')
    if ro['offset'] + ro['size'] > len(data) or ro['address'] + ro['size'] > _VA_LIMIT:
        raise ValueError('.rodata section overruns the image')
    blob = data[ro['offset']:ro['offset'] + ro['size']]
    out = {}
    for name in WRITER_NAMES:
        for m in re.finditer(re.escape(name.encode()), blob):
            sites = leas.get(ro['address'] + m.start(), [])
            for site in _site_list(sites, 'name lea'):
                f = find(site)
                if f is not None:
                    out.setdefault(name, set()).add(_frame_shape(f, 'name frame')[0])
    return out


def ancestors(start, calls, find, depth):
    _require_fields('_frame_shape', '_site_list', '_va')
    _va(start, 'ancestor walk start')
    if type(calls) is not dict or not callable(find):
        raise ValueError('ancestor walk requires an exact dict calls and a finder')
    if type(depth) is not int or not 0 <= depth <= 1024:
        raise ValueError('ancestor walk depth must be an exact int in [0, 1024]')
    seen, frontier = {start}, {start}
    for _ in range(depth):
        nxt = set()
        for g in frontier:
            for c in _site_list(calls.get(g, []), 'ancestor call'):
                f = find(c)
                if f is not None:
                    start_of = _frame_shape(f, 'ancestor frame')[0]
                    if start_of not in seen:
                        seen.add(start_of)
                        nxt.add(start_of)
        frontier = nxt
    return seen



def _validate_constants():
    _require_fields('FIRST_VALUE', 'FIXED', 'REFERENCES', '_va')
    if type(FIXED) is not dict or not FIXED:
        raise ValueError('fixed instruction table changed')
    for va, expect in FIXED.items():
        _va(va, 'fixed instruction')
        if (type(expect) is not str or not expect or len(expect) % 2
                or any(ch not in '0123456789abcdef' for ch in expect)):
            raise ValueError('fixed instruction at %#x is not canonical hex' % va)
    seen = set()
    for va, prefix, length, target in REFERENCES:
        _va(va, 'reference')
        _va(target, 'reference target')
        if va in seen or type(prefix) is not bytes or not prefix or length != len(prefix) + 4:
            raise ValueError('reference at %#x changed shape' % va)
        seen.add(va)
    for target, label in FIRST_VALUE.items():
        _va(target, 'first value writer')
        if type(label) is not str or not label:
            raise ValueError('first value writer label changed')


def bind(data, fdes):
    _require_fields('CALL_PATH_WRITERS', 'Counter', 'DATE_SLOT', 'DISPLAY_78', 'DISPLAY_A', 'DISPLAY_B', 'FIRST_VALUE', 'FIXED', 'LINE_WRITER', 'RECORDED_CALL_SITES', 'RECORDED_CLASSES', 'RECORDED_FIRST', 'RECORDED_FUNCTIONS', 'RECORDED_TIED', 'REFERENCES', 'RELATIVE', 'SHA256', 'TIME_SLOT', 'TIME_WRITER', 'TWIN_A', 'TWIN_B', 'TWIN_TIME_WRITERS', '_validate_constants', '_window', 'ancestors', 'calls_in', 'display_steps', 'fixed', 'frame_finder', 'index_calls', 'index_leas', 'name_functions', 'rip_target', 'text', 'validate_result')
    if type(data) is not bytes:
        raise ValueError('census requires exact bytes data')
    _validate_constants()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    displays = {hex(va): display_steps(data, va) for va in (DISPLAY_78, DISPLAY_A, DISPLAY_B)}
    if len(set(displays.values())) != 1 or displays[hex(DISPLAY_78)] != (DATE_SLOT, TIME_SLOT):
        raise ValueError('display shapes differ')

    base, code = text(data)
    _window(base, code, 'text')
    find = frame_finder(fdes)
    calls = index_calls(base, code, byte_scan=True)
    leas = index_leas(base, code, byte_scan=True)
    sites = calls.get(LINE_WRITER, [])
    framed = []
    for site in sites:
        frame = find(site)
        if frame is None:
            raise ValueError('line writer call site %#x is in no frame' % site)
        framed.append(frame)
    if len(set(framed)) != len(framed):
        raise ValueError('a framer calls the line writer more than once')
    fns = sorted(framed)

    rows, classes, first = [], Counter(), Counter()
    for lo, hi in fns:
        if not base <= lo < hi <= base + len(code):
            raise ValueError('framer frame %#x..%#x leaves the text window' % (lo, hi))
        body = code[lo - base:hi - base]
        inner = calls_in(base, code, lo, hi, byte_scan=True)
        b = body.find(b'\xc6\x00\x5b')
        # The '[' store is three bytes; the first value call must start
        # after it, never inside or before it.
        after = [(a, t) for a, t in inner if b >= 0 and a >= lo + b + 3]
        timed = [a for a, t in after if t == TIME_WRITER]
        row = {'fn': hex(lo)}
        if any(t == TIME_WRITER for _, t in inner):
            if not timed:
                raise ValueError('timed framer %#x stores no [ before the time writer' % lo)
            row['framing'] = '[time,value] via 0x4fcd860'
            classes['time_writer'] += 1
        elif b >= 0:
            head = after[0][1] if after else None
            if head not in FIRST_VALUE:
                raise ValueError(f'unexpected first value writer in {lo:#x}')
            row['first_after_bracket'] = hex(head)
            row['framing'] = '[%s,value]' % FIRST_VALUE[head]
            first[hex(head)] += 1
            classes['twin_time' if head in (TWIN_A, TWIN_B) else 'bracket_other'] += 1
        else:
            row['framing'] = 'bare'
            classes['bare'] += 1
        rows.append(row)

    names = name_functions(data, leas, find)
    tied = {}
    for row in rows:
        f = int(row['fn'], 16)
        hits = sorted(n for n, fs in names.items() if fs & ancestors(f, calls, find, 2))
        row['writer'] = ','.join(hits) if hits else 'untied'
        if hits:
            tied[row['fn']] = hits
    for va, label in CALL_PATH_WRITERS.items():
        matches = [r for r in rows if r['fn'] == va]
        if len(matches) != 1:
            raise ValueError('call-path framer %s is missing from the census' % va)
        if matches[0]['framing'] != 'bare':
            raise ValueError('bare framer changed')
        matches[0]['writer'] = label

    result = {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'line_writer': hex(LINE_WRITER),
        'call_sites': len(sites),
        'functions': len(fns),
        'classes': dict(sorted(classes.items())),
        'bracket_first_value_writers': dict(sorted(first.items())),
        'twin_time_writers': dict(TWIN_TIME_WRITERS),
        'displays': {k: {'date_slot': hex(v[0]), 'T': 'mov esi, 0x54', 'time_slot': hex(v[1])}
                     for k, v in displays.items()},
        'name_ties_within_two_call_levels': tied,
        'rows': rows,
        'gates_changed': False,
    }
    if (result['call_sites'] != RECORDED_CALL_SITES
            or result['functions'] != RECORDED_FUNCTIONS
            or result['classes'] != RECORDED_CLASSES
            or result['bracket_first_value_writers'] != RECORDED_FIRST
            or tied != RECORDED_TIED):
        raise ValueError('recorded census identity changed: sites=%d functions=%d '
                         'classes=%s first=%s tied=%s'
                         % (len(sites), len(fns), result['classes'],
                            result['bracket_first_value_writers'], tied))
    return validate_result(result)


_RESULT_KEYS = {
    'target', 'sha256', 'task', 'component', 'line_writer', 'call_sites',
    'functions', 'classes', 'bracket_first_value_writers',
    'twin_time_writers', 'displays', 'name_ties_within_two_call_levels',
    'rows', 'gates_changed',
}


def _canonical_hex(value, name):
    _require_fields('_HEX_RE')
    if type(value) is not str or not _HEX_RE.match(value):
        raise ValueError('%s is not canonical lowercase 0x hex' % name)
    return int(value, 16)


def validate_result(result):
    """One exact packet identity: schema, spellings, rows and totals."""
    _require_fields('CALL_PATH_WRITERS', 'Counter', 'DATE_SLOT', 'DISPLAY_78', 'DISPLAY_A', 'DISPLAY_B', 'FIRST_VALUE', 'LINE_WRITER', 'RECORDED_CALL_SITES', 'RECORDED_CLASSES', 'RECORDED_FIRST', 'RECORDED_FUNCTIONS', 'RECORDED_TIED', 'RELATIVE', 'SHA256', 'TIME_SLOT', 'TWIN_A', 'TWIN_B', 'TWIN_TIME_WRITERS', 'WRITER_NAMES', '_RESULT_KEYS', '_canonical_hex', '_strict_value')
    if type(result) is not dict or set(result) != _RESULT_KEYS:
        raise ValueError('packet result key set changed')
    _strict_value(result, 'packet result')
    exact = {
        'target': RELATIVE, 'sha256': SHA256, 'task': 'RE-008',
        'component': 'abci', 'line_writer': hex(LINE_WRITER),
        'call_sites': RECORDED_CALL_SITES, 'functions': RECORDED_FUNCTIONS,
        'classes': RECORDED_CLASSES,
        'bracket_first_value_writers': RECORDED_FIRST,
        'twin_time_writers': TWIN_TIME_WRITERS,
        'name_ties_within_two_call_levels': RECORDED_TIED,
    }
    for key, want in exact.items():
        got = result[key]
        if type(got) is not type(want) or got != want:
            raise ValueError('packet %s changed' % key)
    if result['gates_changed'] is not False:
        raise ValueError('packet gates_changed changed')
    displays = result['displays']
    want_displays = {hex(va): {'date_slot': hex(DATE_SLOT), 'T': 'mov esi, 0x54',
                               'time_slot': hex(TIME_SLOT)}
                     for va in (DISPLAY_78, DISPLAY_A, DISPLAY_B)}
    if type(displays) is not dict or displays != want_displays:
        raise ValueError('packet displays changed')
    rows = result['rows']
    if type(rows) is not list or len(rows) != RECORDED_FUNCTIONS:
        raise ValueError('packet row count changed')
    classes, first, tied = Counter(), Counter(), {}
    previous = -1
    for row in rows:
        if type(row) is not dict or not {'fn', 'framing', 'writer'} <= set(row) <= {
                'fn', 'framing', 'writer', 'first_after_bracket'}:
            raise ValueError('packet row key set changed')
        fn = _canonical_hex(row['fn'], 'packet row fn')
        if fn <= previous:
            raise ValueError('packet rows are not strictly increasing')
        previous = fn
        framing, writer = row['framing'], row['writer']
        if type(framing) is not str or type(writer) is not str:
            raise ValueError('packet row labels must be exact strings')
        if framing == 'bare':
            if 'first_after_bracket' in row:
                raise ValueError('bare row carries a first value writer')
            classes['bare'] += 1
        elif framing == '[time,value] via 0x4fcd860':
            if 'first_after_bracket' in row:
                raise ValueError('timed row carries a first value writer')
            classes['time_writer'] += 1
        else:
            head = _canonical_hex(row.get('first_after_bracket'), 'first value writer')
            if head not in FIRST_VALUE or framing != '[%s,value]' % FIRST_VALUE[head]:
                raise ValueError('packet bracket framing changed')
            first[hex(head)] += 1
            classes['twin_time' if head in (TWIN_A, TWIN_B) else 'bracket_other'] += 1
        if row['fn'] in CALL_PATH_WRITERS:
            if framing != 'bare' or writer != CALL_PATH_WRITERS[row['fn']]:
                raise ValueError('call-path writer row changed')
        elif writer == 'untied':
            pass
        else:
            hits = writer.split(',')
            if hits != sorted(set(hits)) or any(h not in WRITER_NAMES for h in hits):
                raise ValueError('packet writer tie changed')
            tied[row['fn']] = hits
    if dict(classes) != RECORDED_CLASSES or dict(first) != RECORDED_FIRST:
        raise ValueError('packet row totals changed')
    if tied != RECORDED_TIED:
        raise ValueError('packet name ties changed')
    return result


def _strict_value(value, name, active=()):
    # Exact shapes were checked recursively with no cycle tracking,
    # so a cyclic exact dict/list recursed until RecursionError
    # instead of refusing like every other malformed spelling.
    # Track containers on the current path only, so a shared
    # acyclic sub-record still renders in each place it appears.
    _require_fields('_strict_value')
    if type(value) is dict:
        if id(value) in active:
            raise ValueError('%s holds a cyclic value' % name)
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError('%s keys must be exact strings' % name)
            _strict_value(item, name, active + (id(value),))
    elif type(value) is list:
        if id(value) in active:
            raise ValueError('%s holds a cyclic value' % name)
        for item in value:
            _strict_value(item, name, active + (id(value),))
    elif type(value) not in (str, int, bool) and value is not None:
        raise ValueError('%s holds a non-JSON-exact value' % name)


def render(result):
    _require_fields('_strict_value', 'json')
    if type(result) is not dict:
        raise ValueError('render requires an exact dict result')
    _strict_value(result, 'render result')
    return (json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + '\n').encode()


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate packet key: %s' % key)
        out[key] = value
    return out


def read_packet(path):
    """Read the committed packet through the strict identity reader."""
    _require_fields('Path', '_unique_object', 'json', 'render', 'validate_result')
    if not isinstance(path, Path):
        raise ValueError('packet path must be a Path')
    raw = path.read_bytes()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError('packet is not UTF-8') from None
    def reject(name):
        raise ValueError('packet constant %s is not JSON' % name)
    def reject_float(spelling):
        raise ValueError('packet float %s is not an exact count' % spelling)
    try:
        result = json.loads(text, object_pairs_hook=_unique_object,
                            parse_constant=reject, parse_float=reject_float)
    except ValueError:
        raise
    validate_result(result)
    if render(result) != raw:
        raise ValueError('packet bytes are not the canonical rendering')
    return raw, result


def generate(binary=TARGET, output=PACKET, write=True):
    _require_fields('Path', 'RELATIVE', 'ROOT', 'SHA256', 'bind', 'check', 'fde_extents', 'manifest_item', 'render')
    if not isinstance(binary, Path) or not isinstance(output, Path):
        raise ValueError('generate requires exact Path binary and output')
    if type(write) is not bool:
        raise ValueError('generate write flag must be an exact bool')
    identity = manifest_item(ROOT, RELATIVE)
    if type(identity) is not dict or identity.get('sha256') != SHA256:
        raise ValueError('pinned node #115 digest changed')
    check(binary, identity)
    data = binary.read_bytes()
    if type(data) is not bytes:
        raise ValueError('pinned node #115 image is not exact bytes')
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    if write:
        output.mkdir(parents=True, exist_ok=True)
        (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = None
    if args.check:
        expected, _ = read_packet(PACKET / 'evidence.json')
    # A check against the committed packet must never overwrite it first:
    # only a scratch --out directory receives the regenerated evidence.
    write = not (args.check and args.out.resolve() == PACKET.resolve())
    result = generate(output=args.out, write=write)
    if args.check and render(result) != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('classes=%s first=%s' % (result['classes'], result['bracket_first_value_writers']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
