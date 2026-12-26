#!/usr/bin/env python3
"""Bind the first stage of the node #115 shared value observer at 0x1547530.

The block-step recorder (RE-008) and 67 other call sites reach this routine
through slot 0x64e1010 with (state, count, Location, value). This tool binds
the observer window from entry to the running-maximum store, and the
12-byte wall-clock tuple provider it calls first.

The captured binary is not executed. objdump and readelf are not started.
Addresses are ELF virtual addresses; ends are exclusive.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from artifacts import ROOT, check, manifest_item
from elf_index import sections
from fde_extents import fde_extents

RELATIVE = 'artifacts/node/115/hl-node'
TARGET = ROOT / RELATIVE
PACKET = ROOT / 'research/work-items/RE-008-abci-step-observer-115'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

OBSERVER = 0x1547530
OBSERVER_END = 0x1548ba3
WINDOW_END = 0x15478e8  # the instruction after the running-maximum store at 0x15478e0
EPILOGUE = 0x154866c
OVERFLOW_PANIC = 0x1548a0b
OBSERVER_SLOT = 0x64e1010

PROVIDER = 0x1629690
PROVIDER_END = 0x1629795
PROVIDER_WINDOW_END = 0x162974f  # after the third output store
PROVIDER_SLOT = 0x64e0990
CLOCK = 0x5c842e0
DIFFERENCE = 0x5c84210
DATE_SLOT = 0x64dfff0
DATE_HELPER = 0x1628f50

DEQUE_GROW_SLOT = 0x64e0ea0
DEQUE_GROW = 0x152e190
VEC_GROW_SLOT = 0x64e0080
VEC_GROW = 0x14ca9a0

U64_HI = 0x451210
U64_BIAS = 0x450170
TWO_POW_64 = 0x459090

# (va, opcode prefix, instruction length, expected target)
REFERENCES = (
    (0x1547544, b'\x0f\x84', 6, EPILOGUE),
    (0x1547559, b'\xff\x15', 6, PROVIDER_SLOT),
    (0x15475cb, b'\x0f\x80', 6, OVERFLOW_PANIC),
    (0x15475e1, b'\x66\x0f\x62\x05', 8, U64_HI),
    (0x15475e9, b'\x66\x0f\x5c\x05', 8, U64_BIAS),
    (0x1547705, b'\xf2\x0f\x10\x0d', 8, TWO_POW_64),
    (0x154777f, b'\xff\x15', 6, DEQUE_GROW_SLOT),
    (0x154784a, b'\xf2\x0f\x10\x05', 8, TWO_POW_64),
    (0x15478b5, b'\xff\x15', 6, VEC_GROW_SLOT),
    (0x162969f, b'\xe8', 5, CLOCK),
    (0x16296cb, b'\xe8', 5, DIFFERENCE),
    (0x1629732, b'\xff\x15', 6, DATE_SLOT),
)

SLOTS = {
    OBSERVER_SLOT: OBSERVER,
    PROVIDER_SLOT: PROVIDER,
    DATE_SLOT: DATE_HELPER,
    DEQUE_GROW_SLOT: DEQUE_GROW,
    VEC_GROW_SLOT: VEC_GROW,
}

# Exact non-reference instructions this packet reads (observer window).
FIXED = {
    0x1547541: '4885f6',                    # test rsi, rsi          (count == 0 returns)
    0x154754a: '4989f6',                    # mov r14, rsi           (count)
    0x154754d: '4889fb',                    # mov rbx, rdi           (state)
    0x1547550: 'f20f11442410',              # movsd [rsp+0x10], xmm0 (value)
    0x1547556: '4889e7',                    # mov rdi, rsp           (tuple out)
    0x154755f: '8b3c24',                    # mov edi, [rsp]         (tuple dword 0)
    0x1547562: '39bb40020000',              # cmp [rbx+0x240], edi
    0x1547568: '7447',                      # je 0x15475b1
    0x154756a: '0f57c0',                    # xorps xmm0, xmm0
    0x154756d: '0f118300020000',            # movups [rbx+0x200], xmm0
    0x1547574: '48c7831002000000000000',    # mov qword [rbx+0x210], 0
    0x1547586: '48c7435800000000',          # mov qword [rbx+0x58], 0
    0x154758e: '48c7435000000000',          # mov qword [rbx+0x50], 0
    0x1547596: '89bb40020000',              # mov [rbx+0x240], edi
    0x154759c: '488b0424',                  # mov rax, [rsp]
    0x15475a0: '48898344020000',            # mov [rbx+0x244], rax
    0x15475a7: '8b442408',                  # mov eax, [rsp+8]
    0x15475ab: '89834c020000',              # mov [rbx+0x24c], eax
    0x15475b1: '80bb5c02000001',            # cmp byte [rbx+0x25c], 1
    0x15475b8: '751c',                      # jne 0x15475d6
    0x15475ba: 'b932000000',                # mov ecx, 50
    0x15475c2: '48f7e1',                    # mul rcx
    0x15475dc: '66490f6ec6',                # movq xmm0, r14         (count as u64 -> f64)
    0x15475fd: 'f20f59e3',                  # mulsd xmm4, xmm3       (w = count * value)
    0x1547658: 'f20f108310020000',          # movsd xmm0, [rbx+0x210]
    0x1547660: 'f20f58c4',                  # addsd xmm0, xmm4
    0x154770d: '488b8b00020000',            # mov rcx, [rbx+0x200]
    0x1547714: '4c01f1',                    # add rcx, r14
    0x1547721: '480f42f2',                  # cmovb rsi, rdx (-1)
    0x1547729: '4889b300020000',            # mov [rbx+0x200], rsi
    0x1547730: '488b8b08020000',            # mov rcx, [rbx+0x208]
    0x1547737: '48ffc1',                    # inc rcx
    0x154773a: '480f44ca',                  # cmove rcx, rdx (-1)
    0x154773e: '48898b08020000',            # mov [rbx+0x208], rcx
    0x1547745: '48b9000000000000f07f',      # mov rcx, 0x7ff0000000000000
    0x154774f: '4839c8',                    # cmp rax, rcx
    0x1547752: '7404',                      # je 0x1547758 (infinite sum keeps 2^64)
    0x1547758: 'f20f118b10020000',          # movsd [rbx+0x210], xmm1
    0x1547760: '4c8ba3f8010000',            # mov r12, [rbx+0x1f8]   (sample limit)
    0x1547767: '488b4340',                  # mov rax, [rbx+0x40]    (deque capacity)
    0x154776b: '488b4b58',                  # mov rcx, [rbx+0x58]    (deque length)
    0x154776f: '4839c1',                    # cmp rcx, rax
    0x1547776: '488d7b40',                  # lea rdi, [rbx+0x40]
    0x15477a5: '488b5348',                  # mov rdx, [rbx+0x48]    (deque buffer)
    0x15477a9: '488b7350',                  # mov rsi, [rbx+0x50]    (deque head)
    0x15477ad: '48ffce',                    # dec rsi
    0x15477b0: '4801f0',                    # add rax, rsi
    0x15477b3: '480f43c6',                  # cmovae rax, rsi
    0x15477b7: '48894350',                  # mov [rbx+0x50], rax
    0x15477bb: '48ffc1',                    # inc rcx
    0x15477be: '48894b58',                  # mov [rbx+0x58], rcx
    0x15477c2: 'f20f111cc2',                # movsd [rdx+rax*8], xmm3 (raw value)
    0x15477c7: '4c396358',                  # cmp [rbx+0x58], r12
    0x15477cb: '7604',                      # jbe 0x15477d1
    0x15477cd: '4c896358',                  # mov [rbx+0x58], r12
    0x15477d1: 'f20f58a388000000',          # addsd xmm4, [rbx+0x88]
    0x1547852: '4c037378',                  # add r14, [rbx+0x78]
    0x1547860: '480f42d1',                  # cmovb rdx, rcx (-1)
    0x1547868: '48895378',                  # mov [rbx+0x78], rdx
    0x154786c: '4c8b7370',                  # mov r14, [rbx+0x70]    (vector length)
    0x1547870: '488b9380000000',            # mov rdx, [rbx+0x80]
    0x1547877: '48ffc2',                    # inc rdx
    0x154787a: '480f44d1',                  # cmove rdx, rcx (-1)
    0x154787e: '48899380000000',            # mov [rbx+0x80], rdx
    0x154788f: '4839c8',                    # cmp rax, rcx
    0x1547892: '7404',                      # je 0x1547898
    0x1547898: 'f20f118388000000',          # movsd [rbx+0x88], xmm0
    0x15478a0: '4c3bb3f8010000',            # cmp r14, [rbx+0x1f8]
    0x15478a7: '732b',                      # jae 0x15478d4 (full vector skips the push)
    0x15478a9: '4c3b7360',                  # cmp r14, [rbx+0x60]    (vector capacity)
    0x15478b1: '488d7b60',                  # lea rdi, [rbx+0x60]
    0x15478c3: '488b4368',                  # mov rax, [rbx+0x68]    (vector buffer)
    0x15478c7: 'f2420f111cf0',              # movsd [rax+r14*8], xmm3 (raw value)
    0x15478cd: '49ffc6',                    # inc r14
    0x15478d0: '4c897370',                  # mov [rbx+0x70], r14
    0x15478d4: 'f20f108390000000',          # movsd xmm0, [rbx+0x90]
    0x15478dc: 'f20f5fc3',                  # maxsd xmm0, xmm3
    0x15478e0: 'f20f118390000000',          # movsd [rbx+0x90], xmm0
}

# Provider window: CLOCK(0), difference from (0, 0), days and seconds of day, date helper, three stores.
PROVIDER_FIXED = {
    0x162969a: '4889fb',          # mov rbx, rdi (output)
    0x162969d: '31ff',            # xor edi, edi (clock id 0)
    0x16296a4: '4889442418',      # mov [rsp+0x18], rax
    0x16296a9: '89542420',        # mov [rsp+0x20], edx
    0x16296ad: '48c744242800000000',  # mov qword [rsp+0x28], 0
    0x16296b6: 'c744243000000000',    # mov dword [rsp+0x30], 0
    0x16296fd: '4869c280510100',  # imul rax, rdx, 86400
    0x162972a: '81c23bf90a00',    # add edx, 719163
    0x1629730: '89d7',            # mov edi, edx
    0x1629738: '85c0',            # test eax, eax
    0x1629746: '8903',            # mov [rbx], eax        (dword +0: date helper result)
    0x1629748: '44897b04',        # mov [rbx+4], r15d     (dword +4: seconds of day)
    0x162974c: '896b08',          # mov [rbx+8], ebp      (dword +8: nanoseconds)
}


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

def read_va(data, va, size):
    if type(data) is not bytes or type(va) is not int or type(size) is not int:
        raise ValueError('read requires exact bytes data and int va/size')
    if va < 0 or size <= 0 or va + size > (1 << 64):
        raise ValueError('read span is outside the u64 address space')
    matches = [s for s in sections(data)
               if s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError(f'expected one file-backed mapping at {va:#x}')
    off = matches[0]['offset'] + va - matches[0]['address']
    raw = data[off:off + size]
    if len(raw) != size:
        raise ValueError(f'read at {va:#x} is truncated')
    return off, raw


def rip_target(data, va, prefix, length):
    if type(data) is not bytes or type(va) is not int or type(prefix) is not bytes \
            or type(length) is not int:
        raise ValueError('rip target requires exact bytes data/prefix and int va/length')
    if not prefix or va < 0 or va + length > (1 << 64) \
            or length < len(prefix) + 4:
        raise ValueError(f'instruction at {va:#x} changed')
    _, raw = read_va(data, va, length)
    if len(raw) < len(prefix) + 4 or raw[:len(prefix)] != prefix:
        raise ValueError(f'instruction at {va:#x} changed')
    target = va + length + struct.unpack_from('<i', raw, len(prefix))[0]
    if not 0 <= target < (1 << 64):
        raise ValueError(f'rip target at {va:#x} outside u64 address space')
    return target


def fixed(data, va, expect):
    if type(data) is not bytes or type(va) is not int or type(expect) is not str:
        raise ValueError('fixed check requires exact bytes data, int va and str expect')
    try:
        want = bytes.fromhex(expect)
    except ValueError:
        raise ValueError('fixed check requires a hex expectation') from None
    if not want:
        raise ValueError('fixed check requires a non-empty expectation')
    if read_va(data, va, len(want))[1] != want:
        raise ValueError(f'instruction at {va:#x} changed')


def relocations(data):
    if type(data) is not bytes:
        raise ValueError('relocations require exact bytes data')
    rows = []
    for sec in sections(data):
        if sec['type'] != 4:
            continue
        if sec['size'] % 24:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        blob = data[sec['offset']:sec['offset'] + sec['size']]
        if len(blob) != sec['size']:
            raise ValueError(f"relocation section {sec['name']} is truncated")
        rows.extend(struct.iter_unpack('<QQq', blob))
    return rows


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


def frame(fdes, va):
    if type(fdes) is not list or type(va) is not int:
        raise ValueError('frame requires an exact list of fdes and int va')
    rows = []
    for f in fdes:
        if type(f) is not dict:
            raise ValueError('fde records must be exact dicts with an exact int start')
        start = _exact_field(f, 'start')
        if type(start) is not int:
            raise ValueError('fde records must be exact dicts with an exact int start')
        if start <= va:
            end = _exact_field(f, 'end')
            if type(end) is not int:
                raise ValueError('reached fde end must be an exact int')
            if va < end:
                rows.append((start, end))
    if len(rows) != 1:
        raise ValueError(f'expected one FDE at {va:#x}')
    return rows[0]


def text_census(data, target, slot):
    """Direct E8/E9 rel32 calls to `target`, and FF15/FF25 rip-relative uses of `slot`, in .text."""
    if type(data) is not bytes or type(target) is not int or type(slot) is not int:
        raise ValueError('text census requires exact bytes data and int target/slot')
    texts = [s for s in sections(data) if s['name'] == '.text']
    if len(texts) != 1:
        raise ValueError('expected exactly one .text section')
    text = texts[0]
    raw = data[text['offset']:text['offset'] + text['size']]
    if len(raw) != text['size']:
        raise ValueError('.text section is truncated')
    direct, through_slot = [], []
    for opcode, width, dest, out in ((b'\xe8', 5, target, direct), (b'\xe9', 5, target, direct),
                                     (b'\xff\x15', 6, slot, through_slot),
                                     (b'\xff\x25', 6, slot, through_slot)):
        start = 0
        while True:
            index = raw.find(opcode, start)
            if index < 0 or index + width > len(raw):
                break
            start = index + 1
            site = text['address'] + index
            if site + width + struct.unpack_from('<i', raw, index + len(opcode))[0] == dest:
                out.append((site, opcode.hex()))
    return sorted(direct), sorted(through_slot)


def f64(data, va):
    raw = read_va(data, va, 8)[1]
    if len(raw) != 8:
        raise ValueError(f'f64 read at {va:#x} is truncated')
    return struct.unpack('<d', raw)[0]


def bind(data, fdes):
    if type(data) is not bytes or type(fdes) is not list:
        raise ValueError('bind requires exact bytes data and list fdes')
    if frame(fdes, OBSERVER) != (OBSERVER, OBSERVER_END):
        raise ValueError('observer FDE changed')
    if frame(fdes, PROVIDER) != (PROVIDER, PROVIDER_END):
        raise ValueError('provider FDE changed')
    for va, prefix, length, expect in REFERENCES:
        if rip_target(data, va, prefix, length) != expect:
            raise ValueError(f'reference at {va:#x} changed')
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    for va, expect in PROVIDER_FIXED.items():
        fixed(data, va, expect)
    relocs = relocations(data)
    for slot, target in SLOTS.items():
        rows = [(info, addend) for va, info, addend in relocs if va == slot]
        if rows != [(8, target)]:
            raise ValueError(f'slot {slot:#x} relocation changed')
    if f64(data, TWO_POW_64) != 2.0 ** 64:
        raise ValueError('saturation constant changed')
    direct, through_slot = text_census(data, OBSERVER, OBSERVER_SLOT)
    relative = [va for va, info, addend in relocs if info & 0xffffffff == 8 and addend == OBSERVER]
    if direct or relative != [OBSERVER_SLOT]:
        raise ValueError('observer reference census changed')
    if (0x5b2a24c, 'ff15') not in through_slot:
        raise ValueError('block-step recorder no longer calls the observer')
    if len(through_slot) != 68 or any(op != 'ff15' for _, op in through_slot):
        raise ValueError('observer slot call census changed')
    _, window = read_va(data, OBSERVER, WINDOW_END - OBSERVER)
    _, pwindow = read_va(data, PROVIDER, PROVIDER_WINDOW_END - PROVIDER)
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'observer': {
            'fde': {'start_va': hex(OBSERVER), 'end_va': hex(OBSERVER_END)},
            'window': {'start_va': hex(OBSERVER), 'end_va': hex(WINDOW_END),
                       'bytes': len(window), 'sha256': hashlib.sha256(window).hexdigest()},
            'entry': {'rdi': 'state (rbx)', 'rsi': 'count (r14)', 'xmm0': 'value (rsp+0x10)',
                      'rdx': 'Location: not read or saved before the call at 0x1547559'},
            'count_zero': {'test_va': '0x1547541', 'jump_to_epilogue_va': hex(EPILOGUE)},
            'tuple_call': {'va': '0x1547559', 'slot_va': hex(PROVIDER_SLOT), 'target_va': hex(PROVIDER),
                           'out': 'rsp'},
            'rollover': {'compare': 'dword [rbx+0x240] vs tuple dword +0',
                         'on_difference': ['zero 24 bytes at +0x200 (count, calls, sum)',
                                           'deque length +0x58 = 0', 'deque head +0x50 = 0',
                                           'store tuple at +0x240 (dword 0), +0x244 (bytes 0..7), +0x24c (dword 8)']},
            'count_multiplier': {'flag': 'byte [rbx+0x25c] == 1', 'factor': 50,
                                 'overflow_jump_va': hex(OVERFLOW_PANIC)},
            'weighted_value': 'w = f64(count as u64) * value; negative, infinite or NaN w becomes 0.0; +-0 kept',
            'daily': {'count': '+0x200 += count (saturating)', 'calls': '+0x208 += 1 (saturating)',
                      'sum': '+0x210 += w; an infinite sum is stored as 2^64',
                      'samples': 'deque cap +0x40, buf +0x48, head +0x50, len +0x58: push_front(value), '
                                 'grow via slot %s -> %s when full, then len = min(len, [+0x1f8])'
                                 % (hex(DEQUE_GROW_SLOT), hex(DEQUE_GROW))},
            'lifetime': {'count': '+0x78 += count (saturating)', 'calls': '+0x80 += 1 (saturating)',
                         'sum': '+0x88 += w; an infinite sum is stored as 2^64',
                         'samples': 'vector cap +0x60, buf +0x68, len +0x70: push(value) only while '
                                    'len < [+0x1f8]; grow via slot %s -> %s'
                                    % (hex(VEC_GROW_SLOT), hex(VEC_GROW)),
                         'max': '+0x90 = maxsd(+0x90, value)'},
            'saturation_constant': {'va': hex(TWO_POW_64), 'value': f64(data, TWO_POW_64)},
        },
        'provider': {
            'fde': {'start_va': hex(PROVIDER), 'end_va': hex(PROVIDER_END)},
            'window': {'start_va': hex(PROVIDER), 'end_va': hex(PROVIDER_WINDOW_END),
                       'bytes': len(pwindow), 'sha256': hashlib.sha256(pwindow).hexdigest()},
            'clock': {'helper_va': hex(CLOCK), 'edi': 0},
            'difference': {'helper_va': hex(DIFFERENCE), 'from': '(0, 0)'},
            'split': 'seconds / 86400 -> days; seconds mod 86400 -> seconds of day',
            'date_call': {'va': '0x1629732', 'slot_va': hex(DATE_SLOT), 'target_va': hex(DATE_HELPER),
                          'edi': 'days + 719163', 'zero_result': 'leaves this window'},
            'output': {'+0': 'date helper result (dword)', '+4': 'seconds of day (dword)',
                       '+8': 'nanoseconds (dword)'},
        },
        'census': {
            'observer_direct_calls': len(direct),
            'observer_relative_relocations': [hex(v) for v in relative],
            'observer_slot_calls': len(through_slot),
            'observer_slot_jumps': 0,
            'recorder_site_va': '0x5b2a24c',
            'encodings': 'E8/E9 rel32 to the observer; FF15/FF25 rip-relative through the slot, in .text; '
                         'R_X86_64_RELATIVE addends',
            'slot_call_sites': [hex(v) for v, _ in through_slot],
        },
        'gates_changed': False,
    }


def _refuse_surrogate_text(value, active=()):
    # A lone surrogate is an exact str but not UTF-8 text:
    # json.dumps would emit it as an invalid JSON escape
    # instead of refusing.
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('JSON requires UTF-8 text') from None
    elif type(value) in (dict, list, tuple):
        if id(value) in active:
            raise ValueError('JSON requires acyclic values')
        active = active + (id(value),)
        items = value.items() if type(value) is dict else enumerate(value)
        for key, item in items:
            if type(value) is dict:
                _refuse_surrogate_text(key, active)
            _refuse_surrogate_text(item, active)


def render(result):
    _refuse_surrogate_text(result)
    if type(result) is not dict:
        raise ValueError('render requires an exact dict result')

    # These are the floating-point constants decoded by bind for #115.
    # Reject floats at every other location, including nested records.
    measured = {
        ('observer', 'saturation_constant', 'value'): 2.0 ** 64,
    }

    def check(value, active=(), path=()):
        if type(value) is float and measured.get(path) == value:
            return
        # The recursive check had no cycle guard, so a cyclic exact
        # dict/list recursed until RecursionError instead of
        # refusing with ValueError. Track only the containers on
        # the current path; a shared acyclic sub-record still
        # renders in each place it appears.
        if type(value) in (str, int, bool, type(None)):
            return
        # bind() records the saturation constant as the exact f64
        # 2.0 ** 64 read at TWO_POW_64; that one float is part of
        # the committed evidence, every other float is fabricated.
        if type(value) is float and value == 2.0 ** 64:
            return
        if type(value) is list:
            if id(value) in active:
                raise ValueError('render requires exact evidence values')
            for index, item in enumerate(value):
                check(item, active + (id(value),), path + (index,))
            return
        if type(value) is dict:
            if id(value) in active:
                raise ValueError('render requires exact evidence values')
            for key, item in value.items():
                if type(key) is not str:
                    raise ValueError('render requires exact text keys')
                check(item, active + (id(value),), path + (key,))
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
    print(f"{result['observer']['fde']['start_va']} slot_calls={result['census']['observer_slot_calls']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
