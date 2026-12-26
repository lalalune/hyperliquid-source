#!/usr/bin/env python3
"""Bind the line framing of the node #115 hourly visor_abci_states log (stage 78).

Stage 77b found that the 'node save visor_abci_state' thread appends one line
to the hourly visor_abci_states log through 0x4e3fe00 -> 0x50e50b0 -> the
compact serializer 0x51addb0. This tool binds:

1. the framer 0x50e50b0: it writes '[', the time through 0x4fcd860, ',', the
   value through 0x51addb0, ']' and a newline, then calls the line writer
   0x14c37f0;
2. the time writer 0x4fcd860: a quoted string. It writes '"', calls
   core::fmt::write (slot 0x64df6f0) with the pieces table 0x649ffd0 and the
   Display function 0x57a6f10, then '"';
3. 0x57a6f10: the date part through slot 0x64e1158 (0x1628bc0, which writes
   '-' separators), the character 'T', then a tail jump through slot
   0x64e1160 (0x162a760, which writes ':' separators and compares the
   nanoseconds with 1000000000) on the value at +4;
4. the two other hourly writers keep a bare object line: the abci_hashes
   framer 0x50e5fc0 (#6034) and the abci_digest_quorum framer 0x50e6fe0
   (#6033) call their serializer and append only a newline;
5. a byte-shape census of the 96 functions that call 0x14c37f0, by whether
   they call 0x4fcd860 and whether they store '[' at a fresh buffer.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses.
"""
import argparse
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from freeze_snapshot_115 import frame, read_va, relative_relocations, text  # noqa: E402


def _exact_packet_path(value, name="output"):
    """Return value as an exact packet directory Path or refuse it.

    generate() used to take its packet directory on trust: the
    Path(...) coercion shape accepts any os.PathLike (whose
    __fspath__ can point anywhere), a tab/newline-bearing string and
    a '..' escape string, and the direct-mkdir shape honours a Path
    subclass with a redirected mkdir and writes into tab-bearing or
    '..' paths -- the evidence packet lands at a fabricated location
    as if it were the packet directory.  Only a concrete pathlib
    Path with clean parts is accepted here, returned unchanged so
    well-formed packets are written byte-for-byte as before;
    anything else is refused with ValueError before any read, mkdir
    or write.
    """
    kind = type(value)
    if kind.__module__ != "pathlib" or kind.__name__ not in (
            "PosixPath", "WindowsPath"):
        raise ValueError(
            "exact packet path refuses %s %s: %r (generate requires a "
            "concrete pathlib Path, not a string, bytes, bool/int or "
            "a PathLike/Path subclass that can redirect the packet)"
            % (name, kind.__name__, value))
    parts = value.parts
    if not parts:
        raise ValueError(
            "exact packet path refuses empty %s: %r" % (name, value))
    for part in parts:
        if part == "..":
            raise ValueError(
                "exact packet path refuses '..' escape in %s: %r"
                % (name, value))
        for ch in part:
            code = ord(ch)
            if code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
                raise ValueError(
                    "exact packet path refuses control/surrogate "
                    "character U+%04X in %s: %r" % (code, name, value))
    return value

def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-hourly-line-framing-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

FRAMER = 0x50e50b0
TIME_WRITER = 0x4fcd860
DISPLAY = 0x57a6f10
LINE_WRITER = 0x14c37f0
COMPACT = 0x51addb0
HASHES_FRAMER = 0x50e5fc0
QUORUM_FRAMER = 0x50e6fe0

FIXED = MappingProxyType({
    # framer 0x50e50b0
    0x50e50ed: 'c6005b',            # mov byte [rax], '['
    0x50e5112: 'e84987eeff',        # call 0x4fcd860 (time)
    0x50e513d: 'c604302c',          # mov byte [rax+rsi], ','
    0x50e5151: 'e85a8c0c00',        # call 0x51addb0 (compact value)
    0x50e51d4: 'c604305d',          # mov byte [rax+rsi], ']'
    0x50e521b: '41c604060a',        # mov byte [r14+rax], '\n'
    0x50e5231: 'e8bae53dfc',        # call 0x14c37f0 (line writer)
    # time writer 0x4fcd860
    0x4fcd889: 'c6043022',          # '"'
    0x4fcd8b0: '488d0559967d00',    # lea rax, 0x57a6f10 (Display)
    0x4fcd8bc: '488d350d274d01',    # lea rsi, 0x649ffd0 (pieces)
    0x4fcd8d2: 'ff15181e5101',      # call [0x64df6f0] (core::fmt::write)
    0x4fcd8ec: 'c6043022',          # '"'
    # Display 0x57a6f10
    0x57a6f23: 'ff152fa2d300',      # call [0x64e1158] (date)
    0x57a6f34: 'be54000000',        # mov esi, 'T'
    0x57a6f4a: '4983c604',          # add r14, 4 (time part)
    0x57a6f5b: 'ff25ffa1d300',      # jmp [0x64e1160] (time)
    0x1628d09: 'be2d000000',        # date: mov esi, '-'
    0x162a81f: 'be3a000000',        # time: mov esi, ':'
    0x162a789: '81f900ca9a3b',      # time: cmp ecx, 1000000000
    # bare framers
    0x50e600e: 'e8cd752900',        # 0x50e5fc0: call 0x537d5e0 (abci_hashes record)
    0x50e60bb: 'c604030a',          # 0x50e5fc0: '\n'
    0x50e702e: 'e87d672900',        # 0x50e6fe0: call 0x537d7b0 (abci_digest_quorum record)
    0x50e70db: 'c604030a',          # 0x50e6fe0: '\n'
    # writers -> framers
    0x4e3ff5c: 'e84f512a00',        # visor_abci_states: call 0x50e50b0
    0x4e3a8dc: 'e8dfb62a00',        # abci_hashes (#6034): call 0x50e5fc0
    0x4e3a15c: 'e87fce2a00',        # abci_digest_quorum (#6033): call 0x50e6fe0
})
RELOCATIONS = MappingProxyType({0x64df6f0: 0x1680500, 0x64e1158: 0x1628bc0, 0x64e1160: 0x162a760})


def fixed(data, va, expect):
    # VA/expect are exact native-width values: an int subclass can
    # spell a different address through __add__/__eq__ than its face
    # value (and bool aliases 0/1), as in the sibling binders.
    _require_fields('read_va')
    if type(data) is not bytes or type(va) is not int or type(expect) is not str:
        raise ValueError('fixed requires exact bytes data, int va and str expect')
    if read_va(data, va, len(expect) // 2) != bytes.fromhex(expect):
        raise ValueError(f'instruction at {va:#x} changed')


def direct_call_sites(code, base, target):
    _require_fields('re', 'struct')
    if type(code) is not bytes or type(base) is not int or type(target) is not int:
        raise ValueError('direct call sites requires exact bytes code and int base/target')
    out = []
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code) and base + i + 5 + struct.unpack_from('<i', code, i + 1)[0] == target:
            out.append(base + i)
    return out


def callees(code, base, lo, hi):
    _require_fields('re', 'struct')
    if type(code) is not bytes or type(base) is not int or type(lo) is not int or type(hi) is not int:
        raise ValueError('callees requires exact bytes code and int base/lo/hi')
    # base/lo/hi are ELF virtual addresses (qwords) naming a range
    # inside the code span: a lo below base sliced from a negative
    # offset (wrapping to the tail of code), an inverted or
    # past-the-span hi silently truncated, and negative or
    # past-qword addresses returned callees no FDE extent names.
    if not 0 <= base <= lo <= hi <= base + len(code) <= 1 << 64:
        raise ValueError('callees range is not an ordered qword range in code')
    body = code[lo - base:hi - base]
    out = set()
    for m in re.finditer(rb'\xe8', body):
        k = m.start()
        if k + 5 <= len(body):
            out.add(lo + k + 5 + struct.unpack_from('<i', body, k + 1)[0])
    return out



def _exact_field(record, name):
    # A modelled field must be stored under its exact name: a
    # str-subclass key hash-equal to the field name in the fde
    # record was read through dict lookup as if it were the
    # documented field. Read the exact stored key at the same
    # arm that reads the field, so fields an arm never reaches
    # stay unread; exact records behave the same.
    if type(record) is not dict:
        raise ValueError('fde records must be exact dicts')
    for key in record:
        if type(key) is str and key == name:
            return record[key]
    raise ValueError('fde record is missing field %r' % name)


def extents(fdes):
    _require_fields('_exact_field')
    # Identity, not membership: a list/tuple subclass whose metaclass
    # lies in __eq__ passes a `type(fdes) in (list, tuple)` check, then
    # spells different FDE records through its own iteration than the
    # records it holds, so the lookup binds extents no record names.
    if type(fdes) is not list and type(fdes) is not tuple:
        raise ValueError('fdes is not a list or tuple of records')
    for fde in fdes:
        if type(fde) is not dict:
            raise ValueError('fde record is not an exact start/end record')
        if type(_exact_field(fde, 'start')) is not int \
                or type(_exact_field(fde, 'end')) is not int:
            raise ValueError('fde record is not an exact start/end record')
    ordered = sorted(fdes, key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def find(va):
        if type(va) is not int:
            raise ValueError('extent lookup requires exact int va')
        import bisect
        i = bisect.bisect_right(starts, va) - 1
        if i < 0 or not ordered[i]['start'] <= va < ordered[i]['end']:
            raise ValueError(f'{va:#x} has no FDE')
        return ordered[i]['start'], ordered[i]['end']
    return find


def bind(data, fdes):
    # The image is the captured binary and the FDEs its frame extents:
    # a mutable image could change under the checks, and a torn FDE
    # record would crash inside the frame lookup instead of being
    # refused as changed evidence.
    _require_fields('COMPACT', 'Counter', 'DISPLAY', 'FIXED', 'FRAMER', 'HASHES_FRAMER', 'LINE_WRITER', 'QUORUM_FRAMER', 'RELATIVE', 'RELOCATIONS', 'SHA256', 'TIME_WRITER', '_exact_field', 'callees', 'direct_call_sites', 'extents', 'fixed', 'frame', 'relative_relocations', 'text')
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    if type(fdes) is not list and type(fdes) is not tuple:
        raise ValueError('fdes is not a list or tuple of records')
    for fde in fdes:
        if type(fde) is not dict:
            raise ValueError('fde record is not an exact start/end record')
        if type(_exact_field(fde, 'start')) is not int \
                or type(_exact_field(fde, 'end')) is not int:
            raise ValueError('fde record is not an exact start/end record')
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    rel = relative_relocations(data)
    for slot, target in RELOCATIONS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    find = extents(fdes)
    if frame(fdes, 0x50e5112) != FRAMER or frame(fdes, 0x4fcd8d2) != TIME_WRITER:
        raise ValueError('framer extents changed')
    base, code = text(data)

    # census of line-writer callers
    sites = direct_call_sites(code, base, LINE_WRITER)
    fns = sorted({find(v) for v in sites})
    classes = Counter()
    by_fn = {}
    for lo, hi in fns:
        body = code[lo - base:hi - base]
        timed = TIME_WRITER in callees(code, base, lo, hi)
        bracket = b'\xc6\x00\x5b' in body
        cls = 'time_framed' if timed else ('bracket_no_time' if bracket else 'other')
        classes[cls] += 1
        by_fn[lo] = cls
    if by_fn.get(FRAMER) != 'time_framed':
        raise ValueError('visor framer not time-framed')
    for bare in (HASHES_FRAMER, QUORUM_FRAMER):
        if by_fn.get(bare) != 'other' or TIME_WRITER in callees(code, base, *find(bare)):
            raise ValueError('bare framer changed')
    time_calls = direct_call_sites(code, base, TIME_WRITER)
    # Pin the census this packet reports: 96 line-writer call sites in
    # 96 functions (21 time-framed, 39 bracket-no-time, 36 other) and
    # 27 direct calls to the time writer. Without this a missing or
    # extra caller passed bind and silently rewrote the packet.
    if (len(sites), len(fns), dict(sorted(classes.items())), len(time_calls)) != \
            (96, 96, {'bracket_no_time': 39, 'other': 36, 'time_framed': 21}, 27):
        raise ValueError('line-writer census changed')

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'visor_abci_states_line': {
            'writer_call': hex(0x4e3ff5c) + ' -> framer ' + hex(FRAMER),
            'framing': "'[' (0x50e50ed), time via %s, ',' (0x50e513d), value via %s, ']' (0x50e51d4), "
                       "'\\n' (0x50e521b), line writer %s (0x50e5231)" % (hex(TIME_WRITER), hex(COMPACT), hex(LINE_WRITER)),
            'shape': '[<"time">,<compact visor_abci_state object>]\\n',
        },
        'time_writer': {
            'fn': hex(TIME_WRITER),
            'quotes': [hex(0x4fcd889), hex(0x4fcd8ec)],
            'format': 'core::fmt::write via slot 0x64df6f0 -> 0x1680500, pieces 0x649ffd0, Display ' + hex(DISPLAY),
            'display': "date via slot 0x64e1158 -> 0x1628bc0 ('-' at 0x1628d09), 'T' (0x57a6f34), "
                       "time at +4 via slot 0x64e1160 -> 0x162a760 (':' at 0x162a81f, nanos vs 1e9 at 0x162a789)",
            'direct_calls': len(time_calls),
        },
        'other_hourly_writers': {
            'abci_hashes (#6034)': hex(0x4e3a8dc) + ' -> ' + hex(HASHES_FRAMER) + ': record 0x537d5e0, then \\n (0x50e60bb); no time, no [ ]',
            'abci_digest_quorum (#6033)': hex(0x4e3a15c) + ' -> ' + hex(QUORUM_FRAMER) + ': record 0x537d7b0, then \\n (0x50e70db); no time, no [ ]',
        },
        'line_writer_census': {
            'call_sites': len(sites),
            'functions': len(fns),
            'classes': dict(sorted(classes.items())),
            'rule': "time_framed = calls 0x4fcd860; bracket_no_time = stores '[' at [rax] (c6 00 5b) without it; other = neither",
        },
        'gates_changed': False,
    }


def render(result):
    _require_fields('json')
    if type(result) is not dict:
        raise ValueError('render requires exact dict result')

    def check(value, active=()):
        # Only the top-level dict was exact-checked, so fabricated
        # nested values (floats, tuples, bytes, non-text keys,
        # subclass values) were emitted by json.dumps as if they
        # were the exact evidence bind produces, and a cyclic
        # exact dict/list reached the encoder instead of refusing
        # here. Require exact acyclic evidence values throughout;
        # a shared acyclic sub-record still renders in each place
        # it appears.
        if type(value) is str:
            # Exact str was accepted unchecked: lone-surrogate text
            # cannot occur in the UTF-8 evidence bind produces, yet
            # json.dumps escaped it as an invalid \\udXXX sequence
            # in the rendered packet instead of refusing here.
            try:
                value.encode('utf-8')
            except UnicodeEncodeError:
                raise ValueError(
                    'render requires UTF-8 encodable text') from None
            return
        if type(value) in (int, bool, type(None)):
            return
        if type(value) is list:
            if id(value) in active:
                raise ValueError('render requires exact evidence values')
            for item in value:
                check(item, active + (id(value),))
            return
        if type(value) is dict:
            if id(value) in active:
                raise ValueError('render requires exact evidence values')
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError('render requires exact evidence values')
                check(key, active + (id(value),))
                check(item, active + (id(value),))
            return
        raise ValueError('render requires exact evidence values')

    check(result)
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    if output is not None:
        output = _exact_packet_path(output, 'output')
    _require_fields('RELATIVE', 'ROOT', 'SHA256', 'bind', 'check', 'fde_extents', 'manifest_item', 'render')
    identity = manifest_item(ROOT, RELATIVE)
    check(binary, identity)
    if identity['sha256'] != SHA256:
        raise ValueError('pinned node #115 digest changed')
    data = binary.read_bytes()
    _, fdes, _ = fde_extents(data)
    result = bind(data, fdes)
    if output is not None:
        output.mkdir(parents=True, exist_ok=True)
        (output / 'evidence.json').write_bytes(render(result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    # --check must not rewrite the packet it is checking: with the
    # default --out that is the committed evidence.json itself, so
    # generating into it first would destroy the very bytes the
    # comparison is meant to judge. Render in memory instead.
    result = generate(output=None if args.check else args.out)
    if args.check and render(result) != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    c = result['line_writer_census']
    print(f"line_writer_fns={c['functions']} classes={c['classes']} time_calls={result['time_writer']['direct_calls']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
