#!/usr/bin/env python3
"""Census the node #115 callers of the 0x-prefixed hex encoder (fifty-first stage).

The fiftieth stage found that abci hash-tree leaves are written as d9 42
"0x" + 64 lowercase hex digits by the encoder 0x2eabb50, reached through slot
0x64e4d08. This tool binds:

1. the encoder: rdi = output, rsi = output capacity, rdx = input bytes,
   rcx = input length, r8b = trim flag; it requires capacity > 2*len + 1,
   writes "0x" first, and with r8b set skips the first byte's high hex digit
   when that digit is 0; digits come from the table 0x455d40;
2. a census of every `call [rip+disp]` to the slot (629 sites; no direct
   `call rel32` to 0x2eabb50; 39 RIP-relative loads of the slot are listed
   but not classified);
3. fixed-shape sites, where the 24 bytes before the call hold
   `mov esi, imm32; mov ecx, imm32` and end with `xor r8d, r8d`:
   20 bytes into 42 (440 sites), 32 bytes into 66 (123 sites, including the
   two hash-tree leaf sites of the fiftieth stage), 16 bytes into 34
   (46 sites); every fixed shape has capacity = 2*len + 2 and no trim;
4. the 20 remaining sites, with their enclosing FDE and trim flag.

The captured binary is not executed. objdump and readelf are not started.
"""
import argparse
import bisect
import collections
import json
import re
import struct
from pathlib import Path
from types import MappingProxyType

from artifacts import ROOT, check, manifest_item
from fde_extents import fde_extents
from freeze_snapshot_115 import RELATIVE, TARGET, SHA256, read_va, fixed, relative_relocations, text, direct_calls

PACKET = ROOT / 'research/work-items/RE-008-hex-digest-callers-115'
SLOT, ENCODER, TABLE = 0x64e4d08, 0x2eabb50, 0x455d40
LEAF_SITES = (0x41c5203, 0x41c794d)

FIXED = MappingProxyType({
    0x2eabb51: '488d044d01000000',  # lea rax, [rcx*2+1]
    0x2eabb59: '4839c6',            # cmp rsi, rax
    0x2eabb5c: '0f8622010000',      # jbe (capacity too small)
    0x2eabb62: '66c7073078',        # mov word [rdi], "0x"
    0x2eabb77: '41c1ea04',          # shr r10d, 4 (high digit)
    0x2eabb7b: '410f94c3',          # sete r11b (high digit == 0)
    0x2eabb84: '4584d8',            # test r8b, r11b (trim)
    0x2eabb87: '7514',              # jne: skip the high digit
    0x2eabb89: '488d05b0a15afd',    # lea rax, [rip -> 0x455d40]
    0x41c51f6: 'be42000000',        # leaf site: mov esi, 0x42
    0x41c51fb: 'b920000000',        # mov ecx, 0x20
    0x41c5200: '4531c0',            # xor r8d, r8d
})
TAGS = (b'tx_hash', b'block_hash', b'hash', b'evm', b'abci', b'digest', b'user', b'address')
SHAPE = re.compile(rb'\xbe(.)\x00\x00\x00\xb9(.)\x00\x00\x00', re.S)
MASK64 = (1 << 64) - 1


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

def _exact_va(value, name):
    # Site/function addresses are qwords in the image: a bool/float
    # spelling hash- or slice-aliases a real address, a negative or
    # past-qword value wraps the window slice to unrelated bytes,
    # and a str crashes raw in the arithmetic below.
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError(f'{name} is not an exact qword address: {value!r}')
    return value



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


def _check_fdes(fdes):
    if type(fdes) not in (list, tuple):
        raise ValueError('fdes is not a list or tuple of records')
    for fde in fdes:
        if type(fde) is not dict:
            raise ValueError('fde record is not an exact start/end record')
        _exact_va(_exact_field(fde, 'start'), 'fde start')
        # end is exclusive, so the one-past-the-top spelling is legal.
        end = _exact_field(fde, 'end')
        if type(end) is not int or not 0 <= end <= MASK64 + 1:
            raise ValueError('fde end is not an exact qword bound')
    return fdes


def slot_sites(data):
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    base, code = text(data)
    calls, loads = [], []
    for m in re.finditer(rb'\xff\x15', code):
        i = m.start()
        if i + 6 <= len(code) and base + i + 6 + struct.unpack_from('<i', code, i + 2)[0] == SLOT:
            calls.append(base + i)
    for m in re.finditer(rb'[\x48\x4c]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', code):
        i = m.start()
        if i + 7 <= len(code) and base + i + 7 + struct.unpack_from('<i', code, i + 3)[0] == SLOT:
            loads.append(base + i)
    return calls, loads


def classify(data, calls):
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    if type(calls) not in (list, tuple):
        raise ValueError('calls is not a list or tuple of site addresses')
    for va in calls:
        _exact_va(va, 'call site')
    base, code = text(data)
    shapes, other = collections.defaultdict(list), []
    for va in calls:
        _exact_va(va, 'call site')
        i = va - base
        # The fixed-shape window is the 24 bytes before the 6-byte
        # call: a site outside that span slices a short/wrapped
        # window and was silently filed as an unclassified site.
        if not 24 <= i <= len(code) - 6:
            raise ValueError(f'call site {va:#x} is outside the text window')
        window = code[i - 24:i]
        found = list(SHAPE.finditer(window)) if window[-3:] == b'\x45\x31\xc0' else []
        if found:
            shapes[(found[-1].group(1)[0], found[-1].group(2)[0])].append(va)
            continue
        if window[-3:] == b'\x45\x31\xc0':
            trim = 0
        elif window[-6:-4] == b'\x41\xb8':
            trim = struct.unpack_from('<I', window, 20)[0]
        else:
            trim = None
        other.append((va, trim))
    return shapes, other


def function_of(fdes):
    ordered = sorted(_check_fdes(fdes), key=lambda f: f['start'])
    starts = [f['start'] for f in ordered]

    def start(va):
        _exact_va(va, 'address')
        k = bisect.bisect_right(starts, va) - 1
        if k < 0 or not ordered[k]['start'] <= va < ordered[k]['end']:
            raise ValueError(f'{va:#x} has no FDE')
        return ordered[k]['start']
    return start


def string_ties(data, fdes, functions):
    """Per tag, how many of the functions load (lea rip) a string that starts with that tag."""
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    if type(functions) not in (set, frozenset, list, tuple):
        raise ValueError('functions is not a collection of addresses')
    ends = {f['start']: f['end'] for f in _check_fdes(fdes)}
    for start in functions:
        _exact_va(start, 'function start')
        if start not in ends:
            raise ValueError(f'function {start:#x} has no FDE')
    base, code = text(data)
    ties = collections.Counter()
    for start in functions:
        seg = code[start - base:ends[start] - base]
        seen = set()
        for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', seg):
            if m.start() + 7 > len(seg):
                continue
            target = start + m.start() + 7 + struct.unpack_from('<i', seg, m.start() + 3)[0]
            try:
                head = read_va(data, target, 16)
            except ValueError:
                continue
            seen.update(t.decode() for t in TAGS if head.startswith(t))
        ties.update(seen)
    return dict(sorted(ties.items()))


def bind(data, fdes):
    # The image is the captured binary and the FDEs its frame extents:
    # a mutable image could change under the checks, and a torn FDE
    # record would crash inside the frame lookup instead of being
    # refused as changed evidence.
    if type(data) is not bytes:
        raise ValueError('image is not exact bytes')
    _check_fdes(fdes)
    for va, expect in FIXED.items():
        fixed(data, va, expect)
    if relative_relocations(data).get(SLOT) != ENCODER:
        raise ValueError('slot no longer points at the encoder')
    if read_va(data, TABLE, 16) != b'0123456789abcdef':
        raise ValueError('hex table changed')
    if direct_calls(data, ENCODER):
        raise ValueError('direct calls to the encoder appeared')
    calls, loads = slot_sites(data)
    shapes, other = classify(data, calls)
    # Pin the census this packet reports: 629 slot calls (609 in the
    # three fixed shapes, 20 other) and 39 slot loads. Without this a
    # missing or extra encoder call site passed bind and silently
    # rewrote the reported census.
    if (len(calls), len(loads), sum(len(v) for v in shapes.values()), len(other)) != (629, 39, 609, 20):
        raise ValueError('hex encoder call census changed')
    if {shape: len(sites) for shape, sites in shapes.items()} != {(42, 20): 440, (66, 32): 123, (34, 16): 46}:
        raise ValueError('hex encoder fixed-shape census changed')
    fn = function_of(fdes)
    for (cap, length) in shapes:
        if cap != 2 * length + 2:
            raise ValueError(f'shape capacity {cap:#x} does not fit length {length:#x}')
    if not all(site in shapes.get((0x42, 0x20), []) for site in LEAF_SITES):
        raise ValueError('hash-tree leaf sites left the 32-byte shape')
    table = {}
    for (cap, length), sites in sorted(shapes.items(), key=lambda kv: -len(kv[1])):
        table['%d_bytes' % length] = {
            'capacity': cap, 'output_chars': cap - 2, 'trim': 0, 'sites': len(sites),
            'functions': len({fn(v) for v in sites}), 'first_sites': [hex(v) for v in sites[:5]],
            'functions_loading_tag_strings': string_ties(data, fdes, {fn(v) for v in sites}),
        }
    return {
        'target': RELATIVE,
        'sha256': SHA256,
        'task': 'RE-008',
        'component': 'abci',
        'encoder': {
            'fn': hex(ENCODER), 'slot': hex(SLOT), 'table': hex(TABLE),
            'arguments': 'rdi out, rsi capacity, rdx bytes, rcx length, r8b trim',
            'requires': 'capacity > 2*length + 1', 'prefix': '0x',
            'trim': 'skip the first byte high digit when it is 0 and r8b is set',
        },
        'census': {
            'slot_calls': len(calls), 'direct_calls': 0, 'slot_loads': len(loads),
            'fixed_shape_sites': sum(len(v) for v in shapes.values()), 'other_sites': len(other),
        },
        'fixed_shapes': table,
        'leaf_sites_in_32_byte_shape': [hex(v) for v in LEAF_SITES],
        'other_sites': [{'site': hex(v), 'function': hex(fn(v)),
                         'trim': 'set earlier' if t is None else t} for v, t in other],
        'slot_loads': [hex(v) for v in loads],
        'gates_changed': False,
    }


def render(result):
    if type(result) is not dict:
        raise ValueError('render requires an exact dict result')

    def check(value, active=()):
        # Only the top-level dict was exact-checked, so fabricated
        # nested values (floats, tuples, bytes, non-text keys,
        # subclass values) were emitted by json.dumps as if they
        # were the exact evidence bind produces, and a cyclic
        # exact dict/list reached the encoder instead of refusing
        # here. Require exact acyclic evidence values throughout;
        # a shared acyclic sub-record still renders in each place
        # it appears.
        if type(value) in (str, int, bool, type(None)):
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
    c = result['census']
    print(f"slot_calls={c['slot_calls']} fixed={c['fixed_shape_sites']} other={c['other_sites']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
