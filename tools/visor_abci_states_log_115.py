#!/usr/bin/env python3
"""Bind the node #115 'node save visor_abci_state' periodic task (stage 77b).

Continues #6002/#6004. Stage 34 found that 0x5a39630, reached only through the
relocation at 0x64b8b30, builds a `visor_abci_states` line writer and writes
`hyperliquid_data/visor_abci_state.json`. This tool binds:

1. the spawn: both pollers (0x2aed339 in 0x2aeaef0, 0x2cb8959 in 0x2cb6500)
   box one Arc pointer (8 bytes), and call slot 0x64e1750 -> 0x15d63c0 with
   the 26-byte name `node save visor_abci_state` and the closure vtable
   0x64b8b18 {drop 0x5a5a230, size 8, align 8, call 0x5a39630};
2. the loop body 0x5a39630: a daily writer `visor_abci_states` (17 bytes)
   converted to hourly; then forever: read wrapper 0x5648400 with the name
   `get_visor_state` (15 bytes), path builder 0x5942870 with
   `visor_abci_state`, value writer 0x50de010 (unwrap at node.rs:914:42),
   line writer 0x4e3fe00, then clock_nanosleep(CLOCK_MONOTONIC) for 5 s with
   an EINTR retry;
3. the line writer 0x4e3fe00 serialises its record through 0x50e50b0, whose
   value serializer 0x51addb0 emits the same six field names, in the same
   order and with the same lengths, as the pretty serializer 0x51adf60 used for
   visor_abci_state.json (#6002/#6004);
4. the read wrapper 0x5648400 uses the per-minute counter block at
   runner +0xb50..+0xb68 that #6037 bound in 0x5647720.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import re
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import fixed, read_va, relative_relocations, rip_target, text

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-visor-abci-states-log-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

LOOP = 0x5a39630
VTABLE = 0x64b8b18
READ = 0x5648400
LINE_WRITER = 0x4e3fe00
COMPACT = 0x51addb0
PRETTY = 0x51adf60
STRINGS = {
    0x93b0b6: b'node save visor_abci_state',
    0x93b0d0: b'visor_abci_states',
    0x93b0e1: b'get_visor_state',
    0x4564d0: b'visor_abci_state',
}
FIELDS = ((0x4504e0, 0x10), (0x91f96f, 0x0e), (0x91f97d, 0x06),
          (0x91f983, 0x17), (0x91f99a, 0x0e), (0x91f9a8, 0x0f))
FIELD_NAMES = ('hardfork_version', 'initial_height', 'height',
               'scheduled_freeze_height', 'consensus_time', 'wall_clock_time')
RELOCS = {
    0x64b8b18: 0x5a5a230,   # vtable drop
    0x64b8b30: LOOP,        # vtable call
    0x64e1750: 0x15d63c0,   # spawn slot
    0x64e0f98: 0x1546700,   # daily writer ctor (#5872)
    0x64e0fa0: 0x1546000,   # hourly conversion (#5872)
    0x64b7f70: 0x4564d0,    # &'visor_abci_state'
    0x64e0f88: 0x64ffe50,   # global flush byte (#5878)
}

FIXED = {
    # poller spawn site (0x2aeaef0): box one 8-byte Arc, name length 26
    0x2aed31b: 'bf08000000',            # mov edi, 8          (alloc size)
    0x2aed32f: '488918',                # mov [rax], rbx      (Arc ptr into box)
    0x2aed340: 'be1a000000',            # mov esi, 0x1a       (name length)
    0x2aed345: '4889c2',                # mov rdx, rax        (boxed closure)
    0x2cb8960: 'be1a000000',            # second poller: same name length
    # loop body 0x5a39630
    0x5a39641: '4c8b37',                # mov r14, [rdi]      (Arc ptr from box)
    0x5a39658: 'ba11000000',            # mov edx, 0x11       (len 'visor_abci_states')
    0x5a3967a: '498d4610',              # lea rax, [r14+0x10] (Arc payload)
    0x5a396b0: 'b90f000000',            # mov ecx, 0xf        (len 'get_visor_state')
    0x5a396f4: '4885c0',                # test rax, rax       (value writer Err)
    0x5a39720: '41be05000000',          # mov r14d, 5         (sleep seconds)
    0x5a3975d: 'bf01000000',            # mov edi, 1          (CLOCK_MONOTONIC)
    0x5a39762: '31f6',                  # xor esi, esi        (relative sleep)
    0x5a3976a: 'ffd5',                  # call rbp            (clock_nanosleep)
    0x5a39774: '83f804',                # cmp eax, 4          (EINTR -> retry)
    0x5a397c3: 'be2b000000',            # mov esi, 0x2b       (unwrap message length)
    # read wrapper 0x5648400 vs 0x5647720 (#6037): same counter block
    0x5648442: 'ba01000000',            # mov edx, 1          (blocking mode)
    0x564844c: '498d9d500b0000',        # lea rbx, [r13+0xb50]
    0x5648553: '498985600b0000',        # mov [r13+0xb60], rax (last minute)
    0x56488aa: '49898d680b0000',        # mov [r13+0xb68], rcx (count)
    0x564776c: '498d9d500b0000',        # 0x5647720: lea rbx, [r13+0xb50]
    # line writer 0x4e3fe00: extra flush gate (#5876 shape)
    0x4e3ff75: '4180beaa00000000',      # cmp byte [r14+0xaa], 0
}
REFERENCES = (
    # (instruction va, prefix, length, target)
    (0x2aed320, b'\xff\x15', 6, 0x64df480),
    (0x2aed332, b'\x48\x8d\x3d', 7, 0x93b0b6),
    (0x2aed339, b'\x48\x8d\x0d', 7, VTABLE),
    (0x2aed348, b'\xff\x15', 6, 0x64e1750),
    (0x2cb8952, b'\x48\x8d\x3d', 7, 0x93b0b6),
    (0x2cb8959, b'\x48\x8d\x0d', 7, VTABLE),
    (0x2cb8968, b'\xff\x15', 6, 0x64e1750),
    (0x5a39649, b'\x48\x8d\x35', 7, 0x93b0d0),
    (0x5a3965d, b'\xff\x15', 6, 0x64e0f98),
    (0x5a39670, b'\xff\x15', 6, 0x64e0fa0),
    (0x5a3969f, b'\x48\x8b\x2d', 7, 0x64e11e8),
    (0x5a396bd, b'\x48\x8d\x15', 7, 0x93b0e1),
    (0x5a396c4, b'\xe8', 5, READ),
    (0x5a396cc, b'\x48\x8d\x35', 7, 0x64b7f70),
    (0x5a396d3, b'\xe8', 5, 0x5942870),
    (0x5a396e8, b'\x48\x8d\x0d', 7, 0x64b8b38),
    (0x5a396ef, b'\xe8', 5, 0x50de010),
    (0x5a3971b, b'\xe8', 5, LINE_WRITER),
    (0x5a397a9, b'\x48\x8d\x3d', 7, 0x9382bc),
    (0x5648447, b'\xe8', 5, 0x4e47060),
    (0x564885e, b'\xe8', 5, 0x51eaff0),
    (0x5647767, b'\xe8', 5, 0x4e46b50),
    (0x4e3ff5c, b'\xe8', 5, 0x50e50b0),
    (0x4e3ff7f, b'\x48\x8b\x05', 7, 0x64e0f88),
    (0x50e5151, b'\xe8', 5, COMPACT),
)
LOCATION = (0x64b8b38, b'node/src/node.rs', 914, 42)
SLEEP_LOCATION = (0x64c3bc8, 581, 17)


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

def glob_dat_symbol(data, slot):
    if type(data) is not bytes or type(slot) is not int:
        raise ValueError('symbol lookup requires exact bytes data and int slot')
    from elf_index import sections
    secs = sections(data)
    dynsyms = [s for s in secs if s['name'] == '.dynsym']
    dynstrs = [s for s in secs if s['name'] == '.dynstr']
    if len(dynsyms) != 1 or len(dynstrs) != 1:
        raise ValueError('dynamic symbol sections changed')
    dynsym, dynstr = dynsyms[0], dynstrs[0]
    for sec in secs:
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        blob = data[sec['offset']:sec['offset'] + sec['size']]
        if len(blob) != sec['size']:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        for va, info, _ in struct.iter_unpack('<QQq', blob):
            if va == slot and info & 0xffffffff == 6:
                index = info >> 32
                if index >= dynsym['size'] // 24:
                    raise ValueError('dynamic symbol index is outside .dynsym')
                entry = dynsym['offset'] + index * 24
                if entry + 4 > len(data):
                    raise ValueError('dynamic symbol entry is truncated')
                name_off = struct.unpack_from('<I', data, entry)[0]
                if name_off >= dynstr['size']:
                    raise ValueError('dynamic symbol name is outside .dynstr')
                start = dynstr['offset'] + name_off
                end = data.find(b'\0', start, dynstr['offset'] + dynstr['size'])
                if end < 0:
                    raise ValueError('dynamic symbol name is not terminated in .dynstr')
                try:
                    return data[start:end].decode()
                except UnicodeDecodeError:
                    raise ValueError('dynamic symbol name is not text') from None
    return None


def field_table(data, start, span=0x1b0):
    if type(data) is not bytes or type(start) is not int or type(span) is not int:
        raise ValueError('field table requires exact bytes data and int start/span')
    """(string va, length) pairs: lea rsi,[rip+x] then mov edx,len within 16 bytes."""
    if span < 0:
        raise ValueError('field table span must not be negative')
    code = read_va(data, start, span)
    out = []
    for m in re.finditer(rb'\x48\x8d\x35', code):
        i = m.start()
        if i + 7 > len(code):
            raise ValueError('field table lea is truncated')
        target = start + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
        window = code[i + 7:i + 23]
        k = window.find(b'\xba')
        if k >= 0 and k + 5 <= len(window):
            out.append((target, struct.unpack_from('<I', window, k + 1)[0]))
    return out


def census(data, calls, leas):
    if type(data) is not bytes or type(calls) is not tuple or type(leas) is not tuple \
            or any(type(t) is not int for t in calls + leas):
        raise ValueError('census requires exact bytes data and tuples of int targets')
    """One pass over .text: direct calls to `calls` and RIP-relative lea to `leas`."""
    base, code = text(data)
    found = {t: [] for t in list(calls) + list(leas)}
    for m in re.finditer(rb'\xe8', code):
        i = m.start()
        if i + 5 <= len(code):
            t = base + i + 5 + struct.unpack_from('<i', code, i + 1)[0]
            if t in calls:
                found[t].append(base + i)
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code):
            t = base + i + 7 + struct.unpack_from('<i', code, i + 3)[0]
            if t in leas:
                found[t].append(base + i)
    return found


def location(data, va, rel):
    if type(data) is not bytes or type(va) is not int or type(rel) is not dict:
        raise ValueError('location lookup requires exact bytes data, int va and dict relocs')
    ptr = rel.get(va)
    if type(ptr) is not int:
        raise ValueError(f'location at {va:#x} has no exact relocation target')
    raw = read_va(data, va + 8, 16)
    if len(raw) != 16:
        raise ValueError(f'location record at {va:#x} is truncated')
    length, line, col = struct.unpack('<QII', raw)
    return read_va(data, ptr, length), line, col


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


def bind(data, fdes):
    if type(data) is not bytes or type(fdes) is not list:
        raise ValueError('bind requires exact bytes data and list fdes')
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, prefix, length, target in REFERENCES:
        if rip_target(data, va, prefix, length) != target:
            raise ValueError(f'reference at {va:#x} changed')
    rel = relative_relocations(data)
    for slot, target in RELOCS.items():
        if rel.get(slot) != target:
            raise ValueError(f'relocation at {slot:#x} changed')
    vt_raw = read_va(data, VTABLE + 8, 24)
    if len(vt_raw) != 24:
        raise ValueError('closure vtable read is truncated')
    vt = struct.unpack('<QQQ', vt_raw)
    if vt[:2] != (8, 8):
        raise ValueError('closure vtable size/align changed')
    for va, s in STRINGS.items():
        if read_va(data, va, len(s)) != s:
            raise ValueError(f'string at {va:#x} changed')
    if glob_dat_symbol(data, 0x64e11e8) != 'clock_nanosleep':
        raise ValueError('sleep slot symbol changed')
    loc = location(data, LOCATION[0], rel)
    if loc != LOCATION[1:]:
        raise ValueError('value writer Location changed')
    if location(data, SLEEP_LOCATION[0], rel)[1:] != SLEEP_LOCATION[1:]:
        raise ValueError('sleep Location changed')
    compact, pretty = field_table(data, COMPACT), field_table(data, PRETTY)
    if compact[:6] != list(FIELDS) or pretty[:6] != list(FIELDS):
        raise ValueError('visor state field table changed')
    names = [read_va(data, va, n).decode() for va, n in FIELDS]
    if names != list(FIELD_NAMES):
        raise ValueError('visor state field names changed')

    found = census(data, calls=(LOOP, READ, LINE_WRITER, COMPACT), leas=(VTABLE, 0x93b0b6))
    starts = {}
    for f in fdes:
        if type(f) is not dict:
            raise ValueError('fde records must be exact dicts with an exact int start')
        start = _exact_field(f, 'start')
        if type(start) is not int:
            raise ValueError('fde records must be exact dicts with an exact int start')
        if start in starts:
            raise ValueError('duplicate fde start')
        if start in (LOOP, READ, 0x5647720, LINE_WRITER, 0x50e50b0):
            end = _exact_field(f, 'end')
            if type(end) is not int:
                raise ValueError('reached fde end must be an exact int')
            starts[start] = end
    for fn in (LOOP, READ, 0x5647720, LINE_WRITER, 0x50e50b0):
        if fn not in starts:
            raise ValueError(f'{fn:#x} has no FDE')
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'spawn': {
            'vtable': hex(VTABLE),
            'vtable_entries': {'drop': hex(rel[VTABLE]), 'size': vt[0], 'align': vt[1], 'call': hex(rel[0x64b8b30])},
            'vtable_lea_sites': [hex(v) for v in found[VTABLE]],
            'name': STRINGS[0x93b0b6].decode(),
            'name_lea_sites': [hex(v) for v in found[0x93b0b6]],
            'spawner': 'slot 0x64e1750 -> %s (as #6011)' % hex(rel[0x64e1750]),
            'closure': 'one boxed 8-byte Arc pointer; body uses Arc payload +0x10',
        },
        'loop': {
            'fn': hex(LOOP),
            'fde_size': hex(starts[LOOP] - LOOP),
            'direct_calls_to_loop': len(found[LOOP]),
            'writer': '%s daily (slot 0x64e0f98) -> hourly (slot 0x64e0fa0)' % STRINGS[0x93b0d0].decode(),
            'per_tick': [
                'read %s(payload, %r)' % (hex(READ), STRINGS[0x93b0e1].decode()),
                'path 0x5942870(%r) -> value writer 0x50de010, unwrap at %s:%d:%d' % (
                    STRINGS[0x4564d0].decode(), loc[0].decode(), loc[1], loc[2]),
                'line writer %s(hourly writer, value)' % hex(LINE_WRITER),
                'clock_nanosleep(CLOCK_MONOTONIC, relative, 5 s); EINTR retries the remainder; '
                'other errors panic at std thread/unix.rs:%d:%d' % SLEEP_LOCATION[1:],
            ],
            'interval_seconds': 5,
        },
        'line_writer': {
            'fn': hex(LINE_WRITER),
            'record_serializer': '0x50e50b0 -> value serializer %s' % hex(COMPACT),
            'extra_flush': 'writer +0xaa and global byte 0x64ffe50 (as #5876)',
            'callers_of_line_writer': len(found[LINE_WRITER]),
            'callers_of_compact_serializer': len(found[COMPACT]),
        },
        'visor_state_fields': names,
        'fields_match_pretty_serializer': hex(PRETTY),
        'read_wrapper': {
            'fn': hex(READ),
            'direct_calls': len(found[READ]),
            'blocking_body': '0x4e47060 (edx = 1)',
            'counter_block': 'runner +0xb50 lock, +0xb60 last minute, +0xb68 count; '
                             'record via 0x51eaff0 (same block as 0x5647720, #6037)',
        },
        'gates_changed': False,
    }


def render(result):
    if type(result) is not dict:
        raise ValueError('render requires an exact dict result')
    
    def check(value, active=()):
        # Exact shapes were checked recursively with no cycle
        # tracking, so a cyclic exact dict/list recursed until
        # RecursionError instead of refusing like every other
        # malformed spelling. Track containers on the current
        # path only, so a shared acyclic sub-record still
        # renders in each place it appears.
        if type(value) in (str, int, bool, type(None)):
            return
        if type(value) is list:
            if id(value) in active:
                raise ValueError('render requires acyclic evidence')
            for item in value:
                check(item, active + (id(value),))
            return
        if type(value) is dict:
            if id(value) in active:
                raise ValueError('render requires acyclic evidence')
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError('render requires exact text keys')
                check(item, active + (id(value),))
            return
        raise ValueError('render requires exact evidence values')

    check(result)
    return (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    if output is not None:
        output = _exact_packet_path(output, 'output')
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
    print('vtable sites=%s interval=%ss' % (result['spawn']['vtable_lea_sites'], result['loop']['interval_seconds']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
