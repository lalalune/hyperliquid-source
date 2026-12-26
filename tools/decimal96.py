#!/usr/bin/env python3
"""Static Node115 Decimal96 scalar relation. Never executes or emulates captures."""


def strict_int(value, base=None):
    if base is not None:
        if isinstance(base, bool) or not isinstance(base, int):
            raise TypeError("strict_int() base must be an int")
        if base != 0 and not 2 <= base <= 36:
            raise ValueError("strict_int() base must be 0 or 2..36")
    if isinstance(value, bool):
        raise TypeError("strict_int() refuses bool packet integers")
    if isinstance(value, int):
        if base is not None:
            raise TypeError("int() can't convert non-string with explicit base")
        return int(value)
    if not isinstance(value, str):
        raise TypeError(
            f"strict_int() refuses {type(value).__name__} packet integers")
    effective = 10 if base is None else base
    body = value[1:] if value.startswith("-") else value
    if not body:
        raise ValueError(f"malformed packet integer: {value!r}")
    digits, digit_base = body, effective
    prefix = body[:2].lower()
    if prefix in ("0x", "0o", "0b"):
        prefix_base = {"0x": 16, "0o": 8, "0b": 2}[prefix]
        if effective not in (0, prefix_base):
            raise ValueError(f"malformed packet integer: {value!r}")
        digits, digit_base = body[2:], prefix_base
    elif effective == 0:
        digit_base = 10
        if len(body) > 1 and body[0] == "0":
            raise ValueError(f"malformed packet integer: {value!r}")
    if not digits:
        raise ValueError(f"malformed packet integer: {value!r}")
    for char in digits:
        if "0" <= char <= "9":
            digit = ord(char) - 48
        elif "a" <= char <= "z":
            digit = ord(char) - 87
        elif "A" <= char <= "Z":
            digit = ord(char) - 55
        else:
            raise ValueError(f"malformed packet integer: {value!r}")
        if digit >= digit_base:
            raise ValueError(f"malformed packet integer: {value!r}")
    return int(value, effective)
import argparse
import hashlib
import json
from pathlib import Path
import struct
from elf_index import sections
from fde_extents import eh_frame_records

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-decimal96-normalize'
COMPONENT = ROOT / 'src/node115-decimal96-normalize'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
U32, U64 = (1 << 32)-1, (1 << 64)-1
START, END, CUT, STOP = 0x3be4ba0, 0x3be502b, 0x3be4c25, 0x3be4d57

def need(ok, message):
    # The guard every attestation below goes through: a truthy
    # spelling (1, "false") passed as the checked fact, and a
    # non-str message rode into the ValueError unchecked.
    if type(ok) is not bool or type(message) is not str:
        raise ValueError('need requires exact bool condition and str message')
    if not ok:
        raise ValueError(message)

# One validated identity reader for every fact this module attests.
# Sections, parameter immediates and the converter relocation were each
# read ad hoc: a non-allocated debug section answered VA reads, the
# parameter words were read without their instruction bytes, any RELA
# section (a .rela.plt, a duplicate, a non-allocated one) could carry
# the converter binding, bool/float spellings crashed raw or aliased,
# and a bytearray counterfactual image (tools/decimal96_rust.py
# controls) died in sections() before its operands were ever read.
# Everything below goes through the exact readers here, so a fact is
# only attested under the identity it claims.
_SHF_ALLOC = 2
_SHT_NULL = 0
_SHT_RELA = 4
_SHT_NOBITS = 8
_SECTION_FIELDS = {'name', 'type', 'flags', 'address', 'offset', 'size'}
# mov r9d,imm32 / movabs r10,imm64 / movabs r11,imm64: the parameter
# is only the immediate of the instruction that carries it.
_PARAMETER_SITES = ((0x3be4c71, b'\x41\xb9', 4),
                    (0x3be4c77, b'\x49\xba', 8),
                    (0x3be4c81, b'\x49\xbb', 8))
_CONVERTER_SLOT = 0x64e4d00


def _exact(value, name, low, high):
    need(type(value) is int and low <= value <= high,
         '%s must be an exact integer in [%d, %d]' % (name, low, high))
    return value


def _image(data):
    """The image as exact bytes; a bytearray is the counterfactual
    spelling of the same image, anything else names no image."""
    need(type(data) in (bytes, bytearray), 'image must be bytes')
    return bytes(data)


def _validated_sections(secs):
    need(type(secs) is list, 'sections must be the section table')
    for row in secs:
        need(type(row) is dict and set(row) == _SECTION_FIELDS
             and type(row['name']) is str,
             'section record is not the exact section identity')
        for field in ('type', 'flags', 'address', 'offset', 'size'):
            _exact(row[field], 'section ' + field, 0, U64)
    return secs


def digest(raw):
    return hashlib.sha256(_image(raw)).hexdigest()

def mapped(data, secs, va, size):
    """Read size bytes at va through its one allocated file-backed mapping."""
    data = _image(data)
    secs = _validated_sections(secs)
    va = _exact(va, 'virtual address', 0, U64)
    size = _exact(size, 'read size', 1, len(data))
    matches = [s for s in secs
               if s['type'] not in (_SHT_NULL, _SHT_NOBITS)
               and s['flags'] & _SHF_ALLOC
               and s['address'] <= va
               and va+size <= s['address']+s['size']]
    need(len(matches) == 1, 'ambiguous or unmapped image VA')
    s = matches[0]
    off = s['offset']+va-s['address']
    raw = data[off:off+size]
    need(len(raw) == size, 'mapped read is truncated')
    return off, raw


def _rela_records(data, secs):
    """The one .rela.dyn, as exact records keyed by slot.

    Any type-4 section used to be scanned for the binding, so a
    .rela.plt or non-allocated RELA could attest it, a duplicate
    .rela.dyn folded silently, and duplicate slots resolved by
    counting matches instead of refusing the ambiguity.
    """
    rows = [s for s in secs if s['name'] == '.rela.dyn']
    need(len(rows) == 1, 'expected exactly one .rela.dyn section')
    sec = rows[0]
    need(sec['type'] == _SHT_RELA and bool(sec['flags'] & _SHF_ALLOC),
         '.rela.dyn is not an allocated RELA section')
    need(sec['size'] % 24 == 0, '.rela.dyn is not whole RELA records')
    raw = data[sec['offset']:sec['offset']+sec['size']]
    need(len(raw) == sec['size'], '.rela.dyn is truncated')
    records = {}
    for slot, info, addend in struct.iter_unpack('<QQq', raw):
        need(slot % 8 == 0, 'relocation slot is not cell-aligned')
        need(slot not in records, 'duplicate relocation slot')
        if info & 0xffffffff == 8:  # R_X86_64_RELATIVE names its target
            need(info >> 32 == 0 and addend >= 0,
                 'RELATIVE relocation carries a symbol or negative target')
        records[slot] = (info, addend, sec['offset'] + 24*len(records))
    return records

# Entire raw scalar cut is authenticated against records.json, not just anchors.
ANCHORS = {
    0x3be4c4a: '0f84ea000000',  # zero -> shared stores
    0x3be4c52: 'c1ef10',        # flags >> 16
    0x3be4c65: '81e7ff000000',  # 8-bit scale
    0x3be4c6b: '0f84c9000000',  # initial scale0 -> original flags
    0x3be4c71: '41b9cdcccccc',
    0x3be4c77: '49ba9a99999999999919',
    0x3be4c81: '49bbcdcccccccccccccc',
    0x3be4ca7: '49c1e823',
    0x3be4ce5: '48d1ce',
    0x3be4ceb: '7336',          # unsigned >= threshold rejects division
    0x3be4cf6: 'ffcf75a6',
    0x3be4d33: '2500000080',
    0x3be4d3a: '898424b8000000',
    0x3be4d41: '44898424bc000000',
    0x3be4d49: '899424c0000000',
    0x3be4d50: '898c24c4000000',
}

def analyze(data, authenticate=True):
    need(type(authenticate) is bool, 'authenticate must be an exact bool')
    data = _image(data)
    if authenticate:
        need(len(data) == 105896032 and digest(data) == SHA, 'target identity mismatch')
    secs = sections(data)
    off, body = mapped(data, secs, START, END-START)
    _, cut = mapped(data, secs, CUT, STOP-CUT)
    fdes = eh_frame_records(data, secs)[1]
    frame = next((f for f in fdes if f['start'] == START), None)
    need(frame is not None and frame['end'] == END, 'actual enclosing FDE mismatch')
    anchors = []
    for va, expected in ANCHORS.items():
        fileoff, raw = mapped(data, secs, va, len(bytes.fromhex(expected)))
        need(raw.hex() == expected, 'operand/instruction mismatch at '+hex(va))
        anchors.append({'va': hex(va), 'file_offset': hex(fileoff), 'bytes_hex': expected})
    # A real relative relocation in the one .rela.dyn, not the raw
    # on-disk GOT word or a record in some other RELA section, binds
    # the converter.
    records = _rela_records(data, secs)
    need(_CONVERTER_SLOT in records,
         'converter requires one actual RELA binding')
    info, addend, record_off = records[_CONVERTER_SLOT]
    need(info == 8 and addend == START, 'converter relocation mismatch')
    bindings = [{'slot_va': hex(_CONVERTER_SLOT), 'type': 8,
                 'target_va': hex(addend),
                 'record_file_offset': hex(record_off)}]
    return {'target_sha256': SHA, 'coordinate_system': 'ELF image virtual address',
            'start': hex(START), 'end': hex(END), 'bytes': len(body),
            'file_offset': hex(off), 'body_sha256': digest(body), 'fde': frame,
            'cut_start': hex(CUT), 'cut_end': hex(STOP), 'cut_bytes': len(cut),
            'cut_sha256': digest(cut), 'anchors': anchors, 'converter_binding': bindings,
            'scope': 'Scalar value relation after opaque parsers and before opaque formatter; not whole function or original ABI'}

def parameters(data):
    data = _image(data)
    secs = sections(data)
    values = []
    for site, prefix, size in _PARAMETER_SITES:
        need(mapped(data, secs, site, len(prefix))[1] == prefix,
             'parameter instruction changed at ' + hex(site))
        values.append(int.from_bytes(
            mapped(data, secs, site+len(prefix), size)[1], 'little'))
    return tuple(values)

def _exact_word(value, name):
    """Refuse inexact spellings of a u32 Decimal96 word.

    The binary limbs and flags are unsigned 32-bit integers. A bool
    aliases 0/1, a float raises a raw TypeError from the shifts, and
    a negative or over-u32 limb yields a negative or oversized
    "limb" the binary cannot produce (string_spec(-1, 0, 0, 0)
    returned (0, 0, -1, 0)), so only an exact int in u32 range is
    a word. Reserved flag bits stay accepted, as cases() produces
    them.
    """
    need(type(value) is int and 0 <= value <= U32,
         "%s must be an exact u32 word" % name)
    return value


def _exact_words(lo, mid, hi, flags):
    return (_exact_word(lo, "lo"), _exact_word(mid, "mid"),
            _exact_word(hi, "hi"), _exact_word(flags, "flags"))


def limb_relation(lo, mid, hi, flags, params):
    """Hand-authored scalar equations for the selected path, not an emulator."""
    lo, mid, hi, flags = _exact_words(lo, mid, hi, flags)
    # The widths parameters() reads: a u32 multiplier and two u64
    # words. Zero stays allowed -- the counterfactual oracle zeroes
    # an operand -- but an over-width word is one the binary cannot
    # carry, and it used to yield oversized/negative limbs.
    need(type(params) is tuple and len(params) == 3,
         "params must be the exact parameter tuple")
    _exact(params[0], 'multiplier', 0, U32)
    _exact(params[1], 'reject threshold', 0, U64)
    _exact(params[2], 'inverse of five', 0, U64)
    if not (lo | mid | hi):
        return (0, 0, 0, 0)
    scale = (flags >> 16) & 255
    if not scale:
        return flags, hi, lo, mid
    m32, m64, inverse5 = params
    while scale:
        qhi = (hi*m32) >> 35
        nmid = ((hi-10*qhi) << 32) | mid
        qmid = (nmid*m64) >> 64
        nlo = (((mid-10*qmid) & U32) << 32) | lo
        qlo = (nlo*m64) >> 64
        value = (nlo*inverse5) & U64
        rotated = (value >> 1) | ((value & 1) << 63)
        if rotated >= m64:
            break
        hi, mid, lo = qhi, qmid, qlo
        scale -= 1
    return (flags & 0x80000000) | (scale << 16), hi, lo, mid

def string_spec(lo, mid, hi, flags):
    lo, mid, hi, flags = _exact_words(lo, mid, hi, flags)
    n = (hi << 64) | (mid << 32) | lo
    if not n:
        return (0, 0, 0, 0)
    scale = (flags >> 16) & 255
    if not scale:
        return flags, hi, lo, mid
    text = str(n)
    removed = min(scale, len(text)-len(text.rstrip('0')))
    value = strict_int(text[:-removed]) if removed else n
    return ((flags & 0x80000000) | ((scale-removed) << 16),
            value >> 64, value & U32, (value >> 32) & U32)

def cases():
    maximum = (1 << 96)-1
    values = set(range(101))
    for edge in [1 << k for k in (16, 31, 32, 33, 63, 64, 65, 95, 96)]+[10**k for k in range(1, 29)]:
        values.update(n for n in range(edge-2, edge+3) if 0 <= n <= maximum)
    values.update((maximum, maximum-1, maximum//10*10))
    flags = [0, 0x80000000, 0x40000001, 0xc0000001]
    flags += [(s << 16) | sign | reserved for s in (1, 2, 8, 27, 28, 29, 255)
              for sign in (0, 0x80000000) for reserved in (0, 0x40000001)]
    pairs = {(n, f) for n in values for f in flags}
    state = 0x3be4ca0
    for _ in range(1024):
        state = (state*6364136223846793005+1442695040888963407) & ((1 << 128)-1)
        pairs.add((state & maximum, (state >> 96) & U32))
    for n, f in sorted(pairs):
        yield n & U32, (n >> 32) & U32, n >> 64, f

def fixture(data):
    params = parameters(data)
    rows = []
    for inputs in cases():
        result = limb_relation(*inputs, params)
        need(result == string_spec(*inputs), 'static limb/string specifications disagree')
        rows.append('\t'.join(map(str, (*inputs, *result)))+'\n')
    return ''.join(rows).encode()

def validate(binary):
    need(isinstance(binary, Path), 'binary must be a Path')
    data = binary.read_bytes()
    record = analyze(data)
    need(record == json.loads((PACKET/'records.json').read_text()), 'frozen native records differ')
    expected = fixture(data)
    need(expected == (COMPONENT/'target-vectors.tsv').read_bytes(), 'frozen vectors differ')
    return {'status': 'PASS', 'target_sha256': SHA, 'cases': len(expected.splitlines()),
            'fixture_sha256': digest(expected), 'captured_execution_or_emulation': False}

if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, default=ROOT/'artifacts/node/115/hl-node')
    args = p.parse_args()
    print(json.dumps(validate(args.binary), indent=2))
