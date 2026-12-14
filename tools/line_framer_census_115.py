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
    _exact_int(DATE_SLOT, "date slot", 1 << 64, -(1 << 63))
    _exact_int(DISPLAY_78, "display 78", 1 << 64, -(1 << 63))
    _exact_int(DISPLAY_A, "display a", 1 << 64, -(1 << 63))
    _exact_int(DISPLAY_B, "display b", 1 << 64, -(1 << 63))
    _exact_dict(FIRST_VALUE, "first value")
    _exact_pinned(FIRST_VALUE, "first value")
    _exact_dict(FIXED, "fixed")
    _exact_pinned(FIXED, "fixed")
    _exact_int(FMT_SLOT, "fmt slot", 1 << 64, -(1 << 63))
    _exact_int(HASHES_FRAMER, "hashes framer", 1 << 64, -(1 << 63))
    _exact_int(HEX_TABLE, "hex table", 1 << 64, -(1 << 63))
    _exact_int(LINE_WRITER, "line writer", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_int(QUORUM_FRAMER, "quorum framer", 1 << 64, -(1 << 63))
    _exact_tuple(REFERENCES, "references")
    _exact_pinned(REFERENCES, "references")
    _exact_str(RELATIVE, "relative")
    _exact_path(ROOT, "root")
    _exact_str(SHA256, "sha256")
    _exact_path(TARGET, "target")
    _exact_int(TIME_SLOT, "time slot", 1 << 64, -(1 << 63))
    _exact_int(TIME_WRITER, "time writer", 1 << 64, -(1 << 63))
    _exact_int(TWIN_A, "twin a", 1 << 64, -(1 << 63))
    _exact_int(TWIN_B, "twin b", 1 << 64, -(1 << 63))
    _exact_int(VISOR_FRAMER, "visor framer", 1 << 64, -(1 << 63))
    _exact_tuple(WRITER_NAMES, "writer names")
    _exact_pinned(WRITER_NAMES, "writer names")


def index_calls(base, code):
    _exact_int(base, "base")
    _exact_bytes(code, "code")
    _exact_tables()
    calls = {}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            calls.setdefault(base + i + 5 + struct.unpack_from('<i', code, i + 1)[0], []).append(base + i)
    return calls


def index_leas(base, code):
    _exact_int(base, "base")
    _exact_bytes(code, "code")
    _exact_tables()
    leas = {}
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code):
            leas.setdefault(base + i + 7 + struct.unpack_from('<i', code, i + 3)[0], []).append(base + i)
    return leas


def frame_finder(fdes):
    _exact_fdes(fdes)
    _exact_tables()
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def find(va):
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
            return None
        return ordered[i]['start'], ordered[i]['end']
    return find


def calls_in(base, code, lo, hi):
    _exact_int(base, "base")
    _exact_bytes(code, "code")
    _exact_int(lo, "start")
    _exact_int(hi, "end")
    _exact_tables()
    body = code[lo - base:hi - base]
    out = []
    for m in re.finditer(rb'\xe8', body):
        k = m.start()
        if k + 5 <= len(body):
            out.append((lo + k, lo + k + 5 + struct.unpack_from('<i', body, k + 1)[0]))
    return out


def display_steps(data, va):
    """Date slot call, 'T', time slot tail-jump: the 0x57a6f10 shape."""
    _exact_data(data)
    _exact_int(va, "address")
    _exact_tables()
    raw = read_va(data, va, 0x60)
    if raw[0x13:0x15] != b'\xff\x15' or raw[0x24:0x29] != b'\xbe\x54\x00\x00\x00' or raw[0x4b:0x4d] != b'\xff\x25':
        raise ValueError(f'display {va:#x} changed')
    date = rip_target(data, va + 0x13, b'\xff\x15', 6)
    time = rip_target(data, va + 0x4b, b'\xff\x25', 6)
    return date, time


def name_functions(data, leas, find):
    _exact_data(data)
    _exact_dict(leas, "leas")
    _exact_pinned(leas, "leas")
    if not callable(find):
        raise ValueError("find must be callable")
    _exact_tables()
    ro = next(s for s in sections(data) if s['name'] == '.rodata')
    blob = data[ro['offset']:ro['offset'] + ro['size']]
    out = {}
    for name in WRITER_NAMES:
        for m in re.finditer(re.escape(name.encode()), blob):
            for site in leas.get(ro['address'] + m.start(), []):
                f = find(site)
                if f:
                    out.setdefault(name, set()).add(f[0])
    return out


def ancestors(start, calls, find, depth):
    _exact_int(start, "start")
    _exact_dict(calls, "calls")
    _exact_pinned(calls, "calls")
    if not callable(find):
        raise ValueError("find must be callable")
    _exact_int(depth, "depth", 1000)
    _exact_tables()
    seen, frontier = {start}, {start}
    for _ in range(depth):
        nxt = set()
        for g in frontier:
            for c in calls.get(g, []):
                f = find(c)
                if f and f[0] not in seen:
                    seen.add(f[0])
                    nxt.add(f[0])
        frontier = nxt
    return seen


def bind(data, fdes):
    _exact_data(data)
    _exact_fdes(fdes)
    _exact_tables()
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    displays = {hex(va): display_steps(data, va) for va in (DISPLAY_78, DISPLAY_A, DISPLAY_B)}
    if len(set(displays.values())) != 1 or displays[hex(DISPLAY_78)] != (DATE_SLOT, TIME_SLOT):
        raise ValueError('display shapes differ')

    base, code = text(data)
    find = frame_finder(fdes)
    calls = index_calls(base, code)
    leas = index_leas(base, code)
    sites = calls.get(LINE_WRITER, [])
    fns = sorted({find(v) for v in sites if find(v)})

    rows, classes, first = [], Counter(), Counter()
    for lo, hi in fns:
        body = code[lo - base:hi - base]
        inner = calls_in(base, code, lo, hi)
        timed = any(t == TIME_WRITER for _, t in inner)
        b = body.find(b'\xc6\x00\x5b')
        row = {'fn': hex(lo)}
        if timed:
            row['framing'] = '[time,value] via 0x4fcd860'
            classes['time_writer'] += 1
        elif b >= 0:
            after = [t for a, t in inner if a > lo + b]
            head = after[0] if after else None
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
    for va, label in ((HASHES_FRAMER, 'abci_hashes (#6034, by call path)'),
                      (QUORUM_FRAMER, 'abci_digest_quorum (#6033, by call path)')):
        row = next(r for r in rows if r['fn'] == hex(va))
        if row['framing'] != 'bare':
            raise ValueError('bare framer changed')
        row['writer'] = label

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'line_writer': hex(LINE_WRITER),
        'call_sites': len(sites),
        'functions': len(fns),
        'classes': dict(sorted(classes.items())),
        'bracket_first_value_writers': dict(sorted(first.items())),
        'twin_time_writers': {
            hex(TWIN_A): "'\"' (0x2506079), core::fmt::write slot 0x64df6f0 (0x25060c2) with Display 0x26a1370, '\"' (0x25060dc)",
            hex(TWIN_B): "'\"' (0x47794ad), core::fmt::write slot 0x64df6f0 (0x47794f6) with Display 0x4783120",
        },
        'displays': {k: {'date_slot': hex(v[0]), 'T': 'mov esi, 0x54', 'time_slot': hex(v[1])}
                     for k, v in displays.items()},
        'name_ties_within_two_call_levels': tied,
        'rows': rows,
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
    print('classes=%s first=%s' % (result['classes'], result['bracket_first_value_writers']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
