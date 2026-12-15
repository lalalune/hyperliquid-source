#!/usr/bin/env python3
"""Bind the node #115 abci digest check in the two step wrappers (46th stage).

Continues #6019 and #6021. The step wrapper 0x5a04e40 (layout A, #6006) and
its twin 0x5a06600 (layout B) compare 32-byte digests and panic with
"computed abci digest at height=... does not match quorum value ...". This
tool binds:

1. the compare: each wrapper walks a slice of 0x68-byte entries (+0x0 a
   u64 key, +0x48..+0x68 32 bytes), looks the key up in the engine value's
   map at +0x400 and, only when the key is present, compares the 32 bytes
   with pcmpeqb; a mismatch jumps to the panic block;
2. what fills the map: inside each step, a 32-byte value from 0x548dad0 (A)
   or 0x548d8c0 (B) is inserted with the height through 0x5a03fa0, which
   trims the map once it holds 0x33 (51) entries; the step computes it only
   when height % box +0x39c8 (A) / +0x4538 (B, the #5970 divisor) is 0 or
   when bpl is set; 0x548dad0 records into an observer through slot
   0x64e1010 (-> 0x1547530);
3. the bookkeeping: the wrapper stores (1, max entry key) at engine value
   +0x10/+0x18 and, when that tag is set, keeps only map keys above it
   (0x4de5ad0) before calling the step.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import json
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import (RELATIVE, SHA256, TARGET, direct_calls, fixed, frame, read_va,
                                 relative_relocations, rip_target, text)

PACKET = ROOT / 'research/work-items/RE-008-abci-digest-check-115'

WRAPPER_A, WRAPPER_B = 0x5a04e40, 0x5a06600
STEP_A = 0x5a07ec0
DIGEST_A, DIGEST_B = 0x548dad0, 0x548d8c0
INSERT = 0x5a03fa0
PANIC_TEMPLATE = 0x44c993
RECORD_SLOT, RECORD = 0x64e1010, 0x1547530
COMPARE = bytes.fromhex('f3410f6f5548660f74d0f3410f6f4558')

FIXED = {
    # wrapper A: map at engine value +0x400, compare loop over 0x68-byte entries
    0x5a05cc8: '498dac2400040000',      # lea rbp, [r12+0x400]
    0x5a05d07: 'f3410f6f5548',          # movdqu xmm2, [r13+0x48]
    0x5a05d0d: '660f74d0',              # pcmpeqb xmm2, xmm0
    0x5a05d11: 'f3410f6f4558',          # movdqu xmm0, [r13+0x58]
    0x5a05d23: '3dffff0000',            # cmp eax, 0xffff
    0x5a05d2e: '4983c568',              # add r13, 0x68
    0x5a05d4b: '48b80000000000000080',  # movabs rax, 0x8000000000000000 (map mode)
    0x5a05dfb: 'a801',                  # test al, 1 (key not found -> next entry)
    # wrapper A: max key into engine value +0x10/+0x18, then trim below it
    0x5a05c0a: '49894c2410',            # mov [r12+0x10], rcx
    0x5a05c0f: '4989542418',            # mov [r12+0x18], rdx
    0x5a05ea1: '41807c241000',          # cmp byte [r12+0x10], 0
    0x5a05ead: '498b442418',            # mov rax, [r12+0x18]
    0x5a05eb2: '48ffc0',                # inc rax
    # wrapper B: same compare
    0x5a074f6: '498daf00040000',        # lea rbp, [r15+0x400]
    0x5a07527: 'f3410f6f5548',
    0x5a07531: 'f3410f6f4558',
    0x5a07543: '3dffff0000',
    0x5a0754e: '4983c568',
    # steps: divisor and insert target
    0x5a07f85: '488b8ec8390000',        # mov rcx, [rsi+0x39c8]   (A)
    0x5a07fd3: '498dbe00040000',        # lea rdi, [r14+0x400]
    0x5a087e5: '488b8e38450000',        # mov rcx, [rsi+0x4538]   (B)
    0x5a08833: '498dbe00040000',
    # insert: trim once the map holds 0x33 entries
    0x5a03fbd: '488b5318',              # mov rdx, [rbx+0x18]
    0x5a03fc1: '4883fa33',              # cmp rdx, 0x33
}
REFERENCES = (
    (0x5a05d28, b'\x0f\x85', 6, 0x5a060ec),       # mismatch -> panic block (A)
    (0x5a07548, b'\x0f\x85', 6, 0x5a0793f),       # mismatch -> panic block (B)
    (0x5a061ff, b'\x48\x8d\x3d', 7, PANIC_TEMPLATE),
    (0x5a07a54, b'\x48\x8d\x3d', 7, PANIC_TEMPLATE),
    (0x5a05df6, b'\xe8', 5, 0x57f8bb0),           # second map mode lookup
    (0x5a05ee3, b'\xe8', 5, 0x4de5ad0),           # keep keys above the max
    (0x5a05fc9, b'\xe8', 5, STEP_A),
    (0x5a07fce, b'\xe8', 5, DIGEST_A),
    (0x5a07fe5, b'\xe8', 5, INSERT),
    (0x5a0882e, b'\xe8', 5, DIGEST_B),
    (0x5a08845, b'\xe8', 5, INSERT),
    (0x548dbb6, b'\xff\x15', 6, RECORD_SLOT),
)
STRINGS = {
    0x44c994: b'computed abci digest',
    0x44c9b9: b'does not match quorum value',
}

_U64 = (1 << 64) - 1
_RAW_LEAKS = (TypeError, KeyError, AttributeError, IndexError, struct.error,
              StopIteration, OverflowError, RuntimeError)


class EvidenceError(ValueError):
    """Evidence records must be read exactly; aliases and raw leaks refuse."""


def _exact_int(value, lo, hi, message):
    if type(value) is not int or not lo <= value <= hi:
        raise EvidenceError(message)
    return value


def _exact_bytes(value, message):
    if type(value) is not bytes:
        raise EvidenceError(message)
    return value


def _exact_str(value, message):
    if type(value) is not str or not value:
        raise EvidenceError(message)
    return value


def _exact_bool(value, message):
    if type(value) is not bool:
        raise EvidenceError(message)
    return value


def _exact_list(value, message):
    if type(value) is not list:
        raise EvidenceError(message)
    return value


def _exact_dict(value, message):
    if type(value) is not dict:
        raise EvidenceError(message)
    return value


def _exact_path(value, message):
    if type(value) is not Path and type(value) is not type(Path()):
        raise EvidenceError(message)
    return value


def _hex_str(value, message):
    if type(value) is not str or re.fullmatch(r'0x(?:0|[1-9a-f][0-9a-f]*)', value) is None \
            or int(value, 16) > _U64:
        raise EvidenceError(message)
    return value


def _sha256_str(value, message):
    if type(value) is not str or re.fullmatch(r'[0-9a-f]{64}', value) is None:
        raise EvidenceError(message)
    return value


def _call(fn, message, *args):
    try:
        return fn(*args)
    except EvidenceError:
        raise
    except ValueError as error:
        raise EvidenceError(str(error)) from None
    except _RAW_LEAKS:
        raise EvidenceError(message) from None


def _snapshot_text(data):
    result = _call(text, 'evidence text changed', data)
    if type(result) is not tuple or len(result) != 2:
        raise EvidenceError('evidence text changed')
    base, code = result
    _exact_int(base, 0, _U64, 'evidence text changed')
    _exact_bytes(code, 'evidence text changed')
    if base + len(code) > _U64 + 1:
        raise EvidenceError('evidence text changed')
    return base, code


def _snapshot_constants():
    _exact_str(RELATIVE, 'evidence target changed')
    _sha256_str(SHA256, 'pinned node #115 digest changed')
    _exact_bytes(COMPARE, 'compare census changed')
    if not COMPARE:
        raise EvidenceError('compare census changed')
    for name in (WRAPPER_A, WRAPPER_B, STEP_A, DIGEST_A, DIGEST_B, INSERT,
                 PANIC_TEMPLATE, RECORD_SLOT, RECORD):
        _exact_int(name, 0, _U64, 'evidence reference changed')
    _exact_dict(FIXED, 'evidence instruction changed')
    for va, expect in FIXED.items():
        _exact_int(va, 0, _U64, 'evidence instruction changed')
        if type(expect) is not str or re.fullmatch(r'(?:[0-9a-f]{2})+', expect) is None:
            raise EvidenceError('evidence instruction changed')
    if type(REFERENCES) is not tuple:
        raise EvidenceError('evidence reference changed')
    for ref in REFERENCES:
        if type(ref) is not tuple or len(ref) != 4:
            raise EvidenceError('evidence reference changed')
        va, prefix, length, target = ref
        _exact_int(va, 0, _U64, 'evidence reference changed')
        _exact_bytes(prefix, 'evidence reference changed')
        _exact_int(length, 1, 16, 'evidence reference changed')
        _exact_int(target, 0, _U64, 'evidence reference changed')
        if not prefix or length != len(prefix) + 4:
            raise EvidenceError('evidence reference changed')
    _exact_dict(STRINGS, 'evidence string changed')
    for va, expect in STRINGS.items():
        _exact_int(va, 0, _U64, 'evidence string changed')
        _exact_bytes(expect, 'evidence string changed')
        if not expect:
            raise EvidenceError('evidence string changed')


_FDE_BASE_KEYS = {'fde', 'cie', 'start', 'end', 'lsda', 'section'}
_FDE_FULL_KEYS = _FDE_BASE_KEYS | {'index', 'next_index_upper_bound'}


def _snapshot_fdes(fdes):
    _exact_list(fdes, 'evidence fde record changed')
    out = []
    previous = None
    for entry in fdes:
        _exact_dict(entry, 'evidence fde record changed')
        keys = set(entry)
        if keys != _FDE_BASE_KEYS and keys != _FDE_FULL_KEYS:
            raise EvidenceError('evidence fde record changed')
        _exact_int(entry['fde'], 0, _U64, 'evidence fde record changed')
        _exact_int(entry['cie'], 0, _U64, 'evidence fde record changed')
        _exact_int(entry['start'], 0, _U64, 'evidence fde record changed')
        _exact_int(entry['end'], 0, _U64 + 1, 'evidence fde record changed')
        if entry['end'] < entry['start']:
            raise EvidenceError('evidence fde record changed')
        if entry['lsda'] is not None:
            _exact_int(entry['lsda'], 0, _U64, 'evidence fde record changed')
        _exact_str(entry['section'], 'evidence fde record changed')
        if keys == _FDE_FULL_KEYS:
            _exact_int(entry['index'], 0, _U64, 'evidence fde record changed')
            _exact_int(entry['next_index_upper_bound'], 0, _U64 + 1,
                       'evidence fde record changed')
        order = (entry['start'], entry['end'], entry['fde'])
        if previous is not None and order < previous:
            raise EvidenceError('evidence fde record changed')
        previous = order
        out.append(dict(entry))
    return out


def _snapshot_frame(fdes, va, message):
    owner = _call(frame, message, fdes, va)
    return _exact_int(owner, 0, _U64, message)


def lea_refs(data, target):
    _exact_bytes(data, 'evidence data changed')
    _exact_int(target, 0, _U64, 'evidence target changed')
    base, code = _snapshot_text(data)
    out = []
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code) and base + i + 7 + struct.unpack_from('<i', code, i + 3)[0] == target:
            out.append(base + i)
    return out


def bind(data, fdes):
    _snapshot_constants()
    _exact_bytes(data, 'evidence data changed')
    fdes = _snapshot_fdes(fdes)
    for va, expect in FIXED.items():
        _call(fixed, f'instruction at {va:#x} changed', data, va, expect)
    for va, prefix, length, target in REFERENCES:
        got = _call(rip_target, f'reference at {va:#x} changed', data, va, prefix, length)
        if _exact_int(got, 0, _U64, f'reference at {va:#x} changed') != target:
            raise EvidenceError(f'reference at {va:#x} changed')
    for va, expect in STRINGS.items():
        got = _call(read_va, f'string at {va:#x} changed', data, va, len(expect))
        _exact_bytes(got, f'string at {va:#x} changed')
        if len(got) != len(expect) or got != expect:
            raise EvidenceError(f'string at {va:#x} changed')
    relocations = _call(relative_relocations, 'record slot changed', data)
    _exact_dict(relocations, 'record slot changed')
    for slot, addend in relocations.items():
        _exact_int(slot, 0, _U64, 'record slot changed')
        _exact_int(addend, -(1 << 63), (1 << 63) - 1, 'record slot changed')
    if relocations.get(RECORD_SLOT) != RECORD:
        raise EvidenceError('record slot changed')

    base, code = _snapshot_text(data)
    compares = [base + m.start() for m in re.finditer(re.escape(COMPARE), code)]
    if compares != [0x5a05d07, 0x5a07527]:
        raise EvidenceError('compare census changed')
    owners = [hex(_snapshot_frame(fdes, v, 'compare owners changed')) for v in compares]
    if owners != [hex(WRAPPER_A), hex(WRAPPER_B)]:
        raise EvidenceError('compare owners changed')
    inserts = _call(direct_calls, 'insert census changed', data, INSERT)
    _exact_list(inserts, 'insert census changed')
    for site in inserts:
        _exact_int(site, 0, _U64, 'insert census changed')
    if inserts != [0x5a07fe5, 0x5a08845]:
        raise EvidenceError('insert census changed')
    panics = lea_refs(data, PANIC_TEMPLATE)
    panic_frames = [hex(_snapshot_frame(fdes, v, 'panic template frame changed')) for v in panics]

    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'compare': {
            'sites': [hex(v) for v in compares],
            'wrappers': owners,
            'entry': '0x68 bytes; +0x0 u64 key (looked up), +0x48..+0x68 32 bytes compared',
            'map': 'engine value +0x400; two modes: B-tree when +0x400 == 0x8000000000000000 '
                   '(root +0x408, height +0x410), else 0x28-byte ring entries via 0x57f8bb0 '
                   '(len +0x418)',
            'missing_key': 'skip the entry (no compare)',
            'mismatch': 'jne to the panic block; template %s "computed abci digest ... does not '
                        'match quorum value"' % hex(PANIC_TEMPLATE),
        },
        'map_fill': {
            'insert_fn': hex(INSERT),
            'insert_calls': [hex(v) for v in inserts],
            'value_fn': {'A': hex(DIGEST_A), 'B': hex(DIGEST_B)},
            'condition': 'height % box divisor == 0 (A +0x39c8, B +0x4538) or bpl set',
            'trim_at_len': 0x33,
            'value_fn_records': 'call [rip+%s] -> %s (observer record)' % (hex(RECORD_SLOT), hex(RECORD)),
        },
        'bookkeeping': {
            'max_key': 'wrapper A stores (tag, max entry key) at engine value +0x10/+0x18',
            'trim': 'when tag set, keep map keys >= max + 1 (saturating) via 0x4de5ad0, before the step',
        },
        'panic_template_refs': {'sites': [hex(v) for v in panics], 'functions': panic_frames},
        'gates_changed': False,
    }


def _hex_list(value, message, allow_empty=False):
    _exact_list(value, message)
    if not allow_empty and not value:
        raise EvidenceError(message)
    return [_hex_str(site, message) for site in value]


def _snapshot_result(result):
    message = 'evidence result changed'
    _exact_dict(result, message)
    if set(result) != {'target', 'sha256', 'task', 'component', 'compare',
                       'map_fill', 'bookkeeping', 'panic_template_refs', 'gates_changed'}:
        raise EvidenceError(message)
    compare = _exact_dict(result['compare'], message)
    if set(compare) != {'sites', 'wrappers', 'entry', 'map', 'missing_key', 'mismatch'}:
        raise EvidenceError(message)
    sites = _hex_list(compare['sites'], message)
    wrappers = _hex_list(compare['wrappers'], message)
    if len(sites) != len(wrappers):
        raise EvidenceError(message)
    map_fill = _exact_dict(result['map_fill'], message)
    if set(map_fill) != {'insert_fn', 'insert_calls', 'value_fn', 'condition',
                         'trim_at_len', 'value_fn_records'}:
        raise EvidenceError(message)
    value_fn = _exact_dict(map_fill['value_fn'], message)
    if set(value_fn) != {'A', 'B'}:
        raise EvidenceError(message)
    bookkeeping = _exact_dict(result['bookkeeping'], message)
    if set(bookkeeping) != {'max_key', 'trim'}:
        raise EvidenceError(message)
    panic_refs = _exact_dict(result['panic_template_refs'], message)
    if set(panic_refs) != {'sites', 'functions'}:
        raise EvidenceError(message)
    panic_sites = _hex_list(panic_refs['sites'], message, allow_empty=True)
    panic_functions = _hex_list(panic_refs['functions'], message, allow_empty=True)
    if len(panic_sites) != len(panic_functions):
        raise EvidenceError(message)
    return {
        'target': _exact_str(result['target'], message),
        'sha256': _sha256_str(result['sha256'], message),
        'task': _exact_str(result['task'], message),
        'component': _exact_str(result['component'], message),
        'compare': {
            'sites': sites,
            'wrappers': wrappers,
            'entry': _exact_str(compare['entry'], message),
            'map': _exact_str(compare['map'], message),
            'missing_key': _exact_str(compare['missing_key'], message),
            'mismatch': _exact_str(compare['mismatch'], message),
        },
        'map_fill': {
            'insert_fn': _hex_str(map_fill['insert_fn'], message),
            'insert_calls': _hex_list(map_fill['insert_calls'], message),
            'value_fn': {'A': _hex_str(value_fn['A'], message),
                         'B': _hex_str(value_fn['B'], message)},
            'condition': _exact_str(map_fill['condition'], message),
            'trim_at_len': _exact_int(map_fill['trim_at_len'], 0, _U64, message),
            'value_fn_records': _exact_str(map_fill['value_fn_records'], message),
        },
        'bookkeeping': {
            'max_key': _exact_str(bookkeeping['max_key'], message),
            'trim': _exact_str(bookkeeping['trim'], message),
        },
        'panic_template_refs': {'sites': panic_sites, 'functions': panic_functions},
        'gates_changed': _exact_bool(result['gates_changed'], message),
    }


def render(result):
    return (json.dumps(_snapshot_result(result), indent=2, sort_keys=True) + '\n').encode()


def generate(binary=TARGET, output=PACKET):
    _snapshot_constants()
    _exact_path(binary, 'evidence binary changed')
    _exact_path(output, 'evidence output changed')
    identity = _call(manifest_item, f'Invalid artifact record: {binary}', ROOT, RELATIVE)
    _exact_dict(identity, f'Invalid artifact record: {binary}')
    if 'size' not in identity or 'sha256' not in identity:
        raise EvidenceError(f'Invalid artifact record: {binary}')
    _exact_int(identity['size'], 0, _U64, f'Invalid artifact record: {binary}')
    _call(check, f'Invalid artifact record: {binary}', binary, identity)
    _sha256_str(identity['sha256'], 'pinned node #115 digest changed')
    if identity['sha256'] != SHA256:
        raise EvidenceError('pinned node #115 digest changed')
    try:
        data = binary.read_bytes()
    except OSError as error:
        raise EvidenceError(str(error)) from None
    _exact_bytes(data, 'pinned node #115 digest changed')
    extents = _call(fde_extents, 'evidence fde extents changed', data)
    if type(extents) is not tuple or len(extents) != 3:
        raise EvidenceError('evidence fde extents changed')
    summary, fdes, gaps = extents
    _exact_dict(summary, 'evidence fde extents changed')
    _exact_list(gaps, 'evidence fde extents changed')
    result = bind(data, fdes)
    try:
        output.mkdir(parents=True, exist_ok=True)
        (output / 'evidence.json').write_bytes(render(result))
    except OSError as error:
        raise EvidenceError(str(error)) from None
    return result


def main(argv=None):
    if argv is not None:
        _exact_list(argv, 'evidence arguments changed')
        for arg in argv:
            if type(arg) is not str:
                raise EvidenceError('evidence arguments changed')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=PACKET)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args(argv)
    _exact_path(args.out, 'evidence arguments changed')
    try:
        expected = (PACKET / 'evidence.json').read_bytes() if args.check else None
    except OSError as error:
        raise EvidenceError(str(error)) from None
    result = generate(output=args.out)
    try:
        written = (args.out / 'evidence.json').read_bytes() if args.check else None
    except OSError as error:
        raise EvidenceError(str(error)) from None
    if args.check and written != expected:
        raise SystemExit('evidence.json does not match the committed packet')
    print('compares=%s inserts=%s' % (result['compare']['sites'], result['map_fill']['insert_calls']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
