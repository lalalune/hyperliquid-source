#!/usr/bin/env python3
'''RE-012: node #115 CLI info literal and the FDE of its only referrer.

Reads artifacts/node/115/hl-node in place. The target is never executed,
copied or relocated. From the pinned bytes alone this checker re-derives:

  1. the NUL-terminated ASCII literal info in .rodata at VA 0x4312f2;
  2. every direct RIP-relative reference to that VA in .text over the
     documented 32-prefix LEA/MOV/CALL/JMP opcode set: exactly one, at VA
     0x63d4d18 with bytes 48 8d 35 d3 c5 05 fa 48 89 df c7 84 24. The first
     seven bytes are lea rsi,[rip+0xfa05c5d3], so the instruction resolves to
     the literal address;
  3. the .eh_frame FDE that contains that instruction. Its half-open extent is
     start plus the encoded range from the FDE record itself, never the next
     unwind-table start: [0x63d4bbe, 0x63d5428).

Every value recorded in
research/work-items/RE-012-node115-cli-info-literal/evidence.json must equal
the re-derived value, and the corruption controls require the comparator to
reject an altered byte string, FDE start, FDE end, literal address, reference
count, in-FDE offset and token. The target SHA-256 is verified before analysis
and again afterwards.

Nothing here is inferred from symbol names, comments or upstream sources, and
no behaviour of the captured code is executed or claimed.
'''

import hashlib
import json
import struct
from pathlib import Path
def _int_from_bytes_strict(data, byteorder="big", *, signed=False,
                           _expected_width=None):
    """int.from_bytes that refuses a truncated/overlong slice.

    Slicing never raises: raw[offset:offset + width] on a short buffer
    silently yields fewer than width bytes, and int.from_bytes then
    returns a plausible smaller value with the missing high bytes
    treated as absent instead of failing on the truncated field.
    Reject any bytes-like input whose length differs from the width
    the slice was meant to read; an expected width of 0 still yields
    0, and every exact-width input behaves exactly as int.from_bytes.
    """
    if _expected_width is not None and isinstance(
            data, (bytes, bytearray, memoryview)):
        if len(data) != _expected_width:
            raise ValueError(
                "truncated integer field: expected %d byte(s), got %d"
                % (_expected_width, len(data)))
    return int.from_bytes(data, byteorder, signed=signed)



ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
PACKET = ROOT / 'research' / 'work-items' / 'RE-012-node115-cli-info-literal'
EVIDENCE = PACKET / 'evidence.json'

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

TOKEN = b'info'
TOKEN_VA = 0x4312F2
REFERENCE_VA = 0x63D4D18
REFERENCE_BYTES = bytes.fromhex('488d35d3c505fa4889dfc78424')
INSTRUCTION_LENGTH = 7
FDE_START = 0x63D4BBE
FDE_END = 0x63D5428

METADATA = {
    'task': 'RE-012',
    'component': 'node-runtime',
    'question': 'Which node #115 .text instruction references the CLI literal info at 0x4312f2, and what is the authenticated FDE extent of that instruction?',
    'claim_status': 'observation',
    'target_path': 'artifacts/node/115/hl-node',
}

PREFIXES = (
    b'\x48\x8d\x05', b'\x48\x8d\x0d', b'\x48\x8d\x15', b'\x48\x8d\x1d',
    b'\x48\x8d\x25', b'\x48\x8d\x2d', b'\x48\x8d\x35', b'\x48\x8d\x3d',
    b'\x4c\x8d\x05', b'\x4c\x8d\x0d', b'\x4c\x8d\x15', b'\x4c\x8d\x1d',
    b'\x4c\x8d\x25', b'\x4c\x8d\x2d', b'\x4c\x8d\x35', b'\x4c\x8d\x3d',
    b'\x48\x8b\x05', b'\x48\x8b\x0d', b'\x48\x8b\x15', b'\x48\x8b\x1d',
    b'\x48\x8b\x25', b'\x48\x8b\x2d', b'\x48\x8b\x35', b'\x48\x8b\x3d',
    b'\x4c\x8b\x05', b'\x4c\x8b\x0d', b'\x4c\x8b\x15', b'\x4c\x8b\x1d',
    b'\xff\x15', b'\xff\x25',
)

POINTER_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}  # sizes of POINTER_FORMATS below
REQUIRED_SECTIONS = ('.text', '.rodata', '.eh_frame')


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        while True:
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def require_digest(digest, stage):
    if digest != TARGET_SHA256:
        raise AssertionError('%s target digest is %s, pinned %s' % (stage, digest, TARGET_SHA256))
    return digest


def parse_sections(data):
    """Read the ELF64 section table through one validated identity reader.

    Every section must tile inside the file (SHT_NOBITS excepted), carry a
    unique non-empty ASCII name from a contained string table, and keep its
    allocated address range inside 64 bits; anything else is rejected rather
    than silently dropped, truncated or first-match aliased.
    """
    if type(data) is not bytes:
        raise ValueError('parse_sections requires exact bytes data')
    if len(data) < 64 or data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
        raise AssertionError('target is not a little-endian ELF64 file')
    if data[6] != 1:
        raise AssertionError('unsupported ELF identification version %d' % data[6])
    e_type, e_machine = struct.unpack_from('<HH', data, 16)
    if e_type not in (2, 3) or e_machine != 62:
        raise AssertionError('target is not an x86-64 executable/shared object')
    shoff = struct.unpack_from('<Q', data, 0x28)[0]
    shentsize = struct.unpack_from('<H', data, 0x3A)[0]
    shnum = struct.unpack_from('<H', data, 0x3C)[0]
    shstrndx = struct.unpack_from('<H', data, 0x3E)[0]
    if shentsize != 64 or shnum == 0 or shstrndx >= shnum or shoff == 0:
        raise AssertionError('implausible section table header')
    if shoff + shnum * shentsize > len(data):
        raise AssertionError('section table overruns the file')
    raw = []
    for index in range(shnum):
        entry = shoff + index * shentsize
        name_off, sh_type = struct.unpack_from('<II', data, entry)
        flags, addr, offset, size = struct.unpack_from('<QQQQ', data, entry + 8)
        if sh_type != 8 and size and offset + size > len(data):
            raise AssertionError('section %d overruns the file' % index)
        if flags & 0x2 and addr + size > 1 << 64:
            raise AssertionError('section %d address range overflows' % index)
        raw.append((name_off, sh_type, flags, addr, offset, size))
    if raw[shstrndx][1] != 3:
        raise AssertionError('section name table is not SHT_STRTAB')
    string_off = raw[shstrndx][4]
    string_size = raw[shstrndx][5]
    strings = data[string_off:string_off + string_size]
    sections = {}
    for name_off, sh_type, flags, addr, offset, size in raw:
        if name_off >= len(strings):
            raise AssertionError('section name offset outside the string table')
        nul = strings.find(b'\x00', name_off)
        if nul < 0:
            raise AssertionError('section name is not NUL-terminated')
        try:
            name = strings[name_off:nul].decode('ascii')
        except UnicodeDecodeError:
            raise AssertionError('section name is not ASCII')
        if name and name in sections:
            raise AssertionError('duplicate section name %s' % name)
        section = {'type': sh_type, 'flags': flags, 'addr': addr, 'offset': offset, 'size': size}
        sections.setdefault(name, section)
    for name in REQUIRED_SECTIONS:
        if name not in sections:
            raise AssertionError('target has no %s section' % name)
    return sections


def allocated_section(sections, name):
    section = sections.get(name)
    if section is None:
        raise AssertionError('target has no %s section' % name)
    if not section['flags'] & 0x2 or section['type'] == 8:
        raise AssertionError('%s is not a file-backed allocated section' % name)
    if section['addr'] == 0 or section['size'] == 0:
        raise AssertionError('%s has an empty address range' % name)
    return section


def section_offset(sections, va):
    offsets = set()
    for section in sections.values():
        if not section['flags'] & 0x2 or section['type'] == 8:
            continue
        if section['size'] == 0:
            continue
        if section['addr'] <= va < section['addr'] + section['size']:
            offsets.add(section['offset'] + (va - section['addr']))
    if not offsets:
        raise AssertionError('VA 0x%x is outside every allocated section' % va)
    if len(offsets) > 1:
        raise AssertionError('VA 0x%x maps ambiguously through overlapping sections' % va)
    return offsets.pop()


def count_literals(data, section, token):
    if not token:
        raise AssertionError('literal token is empty')
    start = section['offset']
    end = start + section['size']
    if start < 0 or end > len(data):
        raise AssertionError('literal section overruns the file')
    count = 0
    position = data.find(token, start, end)
    while position >= 0:
        after_pos = position + len(token)
        after = data[after_pos] if after_pos < end else None
        before = data[position - 1] if position > start else 0
        if after == 0 and not 0x20 <= before <= 0x7E:
            count += 1
        position = data.find(token, position + 1, end)
    return count


def scan_references(text, text_va, wanted):
    hits = set()
    for prefix in PREFIXES:
        position = text.find(prefix)
        while position >= 0:
            field = position + len(prefix)
            if field + 4 <= len(text):
                displacement = struct.unpack_from('<i', text, field)[0]
                if text_va + field + 4 + displacement == wanted:
                    hits.add(text_va + position)
            position = text.find(prefix, position + 1)
    return sorted(hits)


def read_uleb(data, pos, end):
    """Canonical ULEB128: minimal spelling, value inside 64 bits."""
    value = 0
    shift = 0
    start = pos
    while pos < end:
        byte = data[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise AssertionError('ULEB128 at 0x%x overflows 64 bits' % start)
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if pos - start > 1 and byte == 0:
                raise AssertionError('overlong ULEB128 at 0x%x' % start)
            return value, pos
        shift += 7
        if shift > 63:
            raise AssertionError('ULEB128 at 0x%x overflows 64 bits' % start)
    raise AssertionError('truncated ULEB128 at 0x%x' % pos)


def read_sleb(data, pos, end):
    """Canonical SLEB128: minimal spelling, value inside signed 64 bits."""
    value = 0
    shift = 0
    start = pos
    while pos < end:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if shift > 70:
            raise AssertionError('SLEB128 at 0x%x overflows 64 bits' % start)
        if not byte & 0x80:
            if byte & 0x40:
                value -= 1 << shift
            if not -(1 << 63) <= value < 1 << 63:
                raise AssertionError('SLEB128 at 0x%x overflows 64 bits' % start)
            # Minimal spelling: the final byte must carry a bit the shorter
            # form could not, i.e. re-encoding must reproduce the input.
            if _sleb_bytes(value) != data[start:pos]:
                raise AssertionError('overlong SLEB128 at 0x%x' % start)
            return value, pos
    raise AssertionError('truncated SLEB128 at 0x%x' % pos)


def _sleb_bytes(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


# One DW_EH_PE grammar table shared by the CIE augmentation reader, the FDE
# address reader and the FDE range reader: format -> (size, signed).
POINTER_FORMATS = {0x00: (8, False), 0x02: (2, False), 0x03: (4, False),
                   0x04: (8, False), 0x0A: (2, True), 0x0B: (4, True),
                   0x0C: (8, True)}


def _pointer_size(encoding, applications, indirect):
    fmt = encoding & 0x0F
    if fmt not in POINTER_FORMATS:
        raise AssertionError('pointer format 0x%02x is not supported' % fmt)
    if encoding & 0x70 not in applications:
        raise AssertionError('pointer application 0x%02x is not supported' % encoding)
    if encoding & 0x80 and not indirect:
        raise AssertionError('indirect pointer encoding 0x%02x is not supported' % encoding)
    return POINTER_FORMATS[fmt]


def _decode_pointer(data, pos, end, encoding, section_va, base, address):
    size, signed = _pointer_size(encoding, (0x00, 0x10) if address else (0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70), False)
    if pos + size > end:
        raise AssertionError('encoded pointer at 0x%x overruns its record' % pos)
    value = _int_from_bytes_strict(data[pos:pos + size], 'little', signed=signed, _expected_width=(size))
    if address and encoding & 0x10:
        value += section_va + (pos - base)
    return value, pos + size


def decode_address(data, pos, end, encoding, section_va, base):
    value, pos = _decode_pointer(data, pos, end, encoding, section_va, base, True)
    if not 0 <= value < 1 << 64:
        raise AssertionError('decoded FDE address outside 64 bits')
    return value, pos


def decode_range(data, pos, end, encoding):
    # The range shares the CIE encoding byte; only its format applies.
    value, pos = _decode_pointer(data, pos, end, encoding, 0, 0, False)
    if value <= 0:
        raise AssertionError('non-positive FDE range at 0x%x' % pos)
    return value, pos


def parse_cie(data, pos, end, section_va, base):
    if pos >= end:
        raise AssertionError('empty CIE record')
    version = data[pos]
    pos += 1
    if version not in (1, 3, 4):
        raise AssertionError('unsupported CIE version %d' % version)
    nul = data.find(b'\x00', pos, end)
    if nul < 0:
        raise AssertionError('CIE augmentation string is not NUL-terminated')
    try:
        augmentation = data[pos:nul].decode('ascii')
    except UnicodeDecodeError:
        raise AssertionError('CIE augmentation string is not ASCII')
    pos = nul + 1
    if version == 4:
        if pos + 2 > end or data[pos] != 8 or data[pos + 1] != 0:
            raise AssertionError('unsupported CIE address/segment size')
        pos += 2
    code_align, pos = read_uleb(data, pos, end)
    if code_align == 0:
        raise AssertionError('CIE code alignment factor is zero')
    _, pos = read_sleb(data, pos, end)
    if version == 1:
        if pos >= end:
            raise AssertionError('truncated CIE return register')
        pos += 1
    else:
        _, pos = read_uleb(data, pos, end)
    encoding = 0x00
    has_length = augmentation.startswith('z')
    if augmentation and not has_length:
        raise AssertionError('unsupported CIE augmentation %r' % augmentation)
    if has_length:
        letters = augmentation[1:]
        if len(set(letters)) != len(letters) or not set(letters) <= set('PLRSBG'):
            raise AssertionError('unsupported CIE augmentation %r' % augmentation)
        length, pos = read_uleb(data, pos, end)
        aug_end = pos + length
        if aug_end > end:
            raise AssertionError('CIE augmentation data overruns its record')
        for char in letters:
            if char == 'R':
                if pos >= aug_end:
                    raise AssertionError('CIE FDE encoding overruns augmentation data')
                encoding = data[pos]
                _pointer_size(encoding, (0x00, 0x10), False)
                pos += 1
            elif char == 'L':
                if pos >= aug_end:
                    raise AssertionError('CIE LSDA encoding overruns augmentation data')
                pos += 1
            elif char == 'P':
                if pos >= aug_end:
                    raise AssertionError('CIE personality encoding overruns augmentation data')
                pointer = data[pos]
                size, _ = _pointer_size(pointer, (0x00, 0x10, 0x30), True)
                pos += 1
                if pos + size > aug_end:
                    raise AssertionError('CIE personality pointer overruns augmentation data')
                pos += size
            # 'S', 'B' and 'G' carry no augmentation data.
        if pos != aug_end:
            raise AssertionError('CIE augmentation data is not consumed exactly')
        pos = aug_end
    if pos > end:
        raise AssertionError('CIE record overruns')
    return {'encoding': encoding, 'has_length': has_length}


def parse_fdes(data, section):
    """Tile the whole .eh_frame stream exactly: CIE/FDE records, then only
    a zero terminator and zero padding may follow."""
    base = section['offset']
    section_va = section['addr']
    limit = base + section['size']
    if base < 0 or limit > len(data):
        raise AssertionError('.eh_frame section overruns the file')
    cies = {}
    extents = []
    pos = base
    while pos < limit:
        record = pos
        if pos + 4 > limit:
            raise AssertionError('truncated record length at 0x%x' % record)
        length = struct.unpack_from('<I', data, pos)[0]
        pos += 4
        if length == 0:
            if any(data[pos:limit]):
                raise AssertionError('non-zero bytes after .eh_frame terminator')
            break
        if length == 0xFFFFFFFF:
            if pos + 8 > limit:
                raise AssertionError('truncated 64-bit record length at 0x%x' % record)
            length = struct.unpack_from('<Q', data, pos)[0]
            pos += 8
        if length < 4:
            raise AssertionError('record at 0x%x is shorter than its CIE pointer' % record)
        record_end = pos + length
        if record_end > limit:
            raise AssertionError('FDE record at 0x%x overruns .eh_frame' % record)
        cie_pointer = struct.unpack_from('<I', data, pos)[0]
        field = pos
        pos += 4
        if cie_pointer == 0:
            if record in cies:
                raise AssertionError('duplicate CIE record at 0x%x' % record)
            cies[record] = parse_cie(data, pos, record_end, section_va, base)
        else:
            cie_offset = field - cie_pointer
            cie = cies.get(cie_offset)
            if cie is None:
                raise AssertionError('FDE at 0x%x refers to unknown CIE 0x%x' % (record, cie_offset))
            start, pos = decode_address(data, pos, record_end, cie['encoding'], section_va, base)
            span, pos = decode_range(data, pos, record_end, cie['encoding'])
            if start + span > 1 << 64:
                raise AssertionError('FDE extent at 0x%x overflows 64 bits' % record)
            if cie['has_length']:
                aug_length, pos = read_uleb(data, pos, record_end)
                if pos + aug_length > record_end:
                    raise AssertionError('FDE augmentation data overruns its record')
            extents.append((start, start + span))
        pos = record_end
    return extents


def _exact_equal(recorded, expected):
    if type(recorded) is not type(expected):
        return False
    if isinstance(expected, dict):
        return (set(recorded) == set(expected)
                and all(_exact_equal(recorded[key], expected[key]) for key in expected))
    if isinstance(expected, list):
        return (len(recorded) == len(expected)
                and all(_exact_equal(a, b) for a, b in zip(recorded, expected)))
    return recorded == expected


def compare(recorded, expected):
    if not isinstance(recorded, dict):
        raise AssertionError('evidence.json must hold a JSON object')
    if set(recorded) != set(expected):
        missing = sorted(set(expected) - set(recorded))
        extra = sorted(set(recorded) - set(expected))
        raise AssertionError('evidence schema mismatch; missing %s; unrecorded %s' % (missing, extra))
    for key in sorted(expected):
        if not _exact_equal(recorded[key], expected[key]):
            raise AssertionError('evidence field %s is %r, target bytes give %r' % (key, recorded[key], expected[key]))


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise AssertionError('duplicate evidence key %r' % key)
        out[key] = value
    return out


def load_evidence(path=EVIDENCE):
    """Strict evidence reader: duplicate keys and non-JSON constants are
    rejected instead of last-key-wins / NaN silently attesting the packet."""
    def reject_constant(name):
        raise AssertionError('evidence holds non-JSON constant %s' % name)
    def finite_float(text):
        # An overflowing literal such as 1e999 is valid JSON syntax but
        # decodes to inf, smuggling the same non-finite value past
        # reject_constant that the NaN/Infinity constants are refused for.
        from math import isfinite
        value = float(text)
        if not isfinite(value):
            raise AssertionError('evidence holds non-finite number %s' % text)
        return value
    recorded = json.loads(Path(path).read_text(encoding='utf-8'),
                          object_pairs_hook=_unique_object,
                          parse_constant=reject_constant,
                          parse_float=finite_float)
    if not isinstance(recorded, dict):
        raise AssertionError('evidence.json must hold a JSON object')
    return recorded


def corruption_controls(expected):
    compare(expected, expected)
    mutants = [
        ('reference_bytes_hex', '488d35d3c505fa4889dfc78425'),
        ('fde_start', '0x63d4bbd'),
        ('fde_end', '0x63d5429'),
        ('token', 'infp'),
        ('token_va', '0x4312f3'),
        ('direct_reference_count', 2),
        ('reference_offset_in_fde', 347),
    ]
    for key, value in mutants:
        mutated = dict(expected)
        mutated[key] = value
        if mutated == expected:
            raise AssertionError('control %s does not change the record' % key)
        try:
            compare(mutated, expected)
        except AssertionError:
            continue
        raise AssertionError('comparator accepted an altered %s' % key)
    try:
        require_digest('0' * 64, 'control')
    except AssertionError:
        return
    raise AssertionError('digest guard accepted a wrong digest')


def main():
    if not TARGET.is_file():
        raise AssertionError('missing pinned target: %s' % TARGET)
    before = require_digest(sha256_file(TARGET), 'pre-analysis')
    if not EVIDENCE.is_file():
        raise AssertionError('missing packet evidence: %s' % EVIDENCE)
    data = TARGET.read_bytes()
    require_digest(hashlib.sha256(data).hexdigest(), 'in-memory')

    sections = parse_sections(data)
    rodata = allocated_section(sections, '.rodata')
    text_section = allocated_section(sections, '.text')
    eh_frame = allocated_section(sections, '.eh_frame')

    token_offset = section_offset(sections, TOKEN_VA)
    if data[token_offset:token_offset + len(TOKEN)] != TOKEN:
        raise AssertionError('VA 0x%x does not hold %r' % (TOKEN_VA, TOKEN))
    if data[token_offset + len(TOKEN)] != 0:
        raise AssertionError('literal at 0x%x is not NUL-terminated' % TOKEN_VA)
    occurrences = count_literals(data, rodata, TOKEN)
    if occurrences != 1:
        raise AssertionError('expected one NUL-terminated info literal in .rodata, found %d' % occurrences)

    text_va = text_section['addr']
    text = data[text_section['offset']:text_section['offset'] + text_section['size']]
    references = scan_references(text, text_va, TOKEN_VA)
    if len(references) != 1:
        raise AssertionError('expected one direct reference to 0x%x, found %d' % (TOKEN_VA, len(references)))
    if references[0] != REFERENCE_VA:
        raise AssertionError('direct reference is at 0x%x, pinned 0x%x' % (references[0], REFERENCE_VA))
    reference_offset = text_section['offset'] + (REFERENCE_VA - text_va)
    observed = data[reference_offset:reference_offset + len(REFERENCE_BYTES)]
    if observed != REFERENCE_BYTES:
        raise AssertionError('reference bytes are %s, pinned %s' % (observed.hex(), REFERENCE_BYTES.hex()))
    displacement = struct.unpack_from('<i', data, reference_offset + 3)[0]
    target_va = REFERENCE_VA + INSTRUCTION_LENGTH + displacement
    if target_va != TOKEN_VA:
        raise AssertionError('instruction at 0x%x resolves to 0x%x, not 0x%x' % (REFERENCE_VA, target_va, TOKEN_VA))
    if REFERENCE_VA + INSTRUCTION_LENGTH > text_va + text_section['size']:
        raise AssertionError('reference instruction overruns .text')

    extents = parse_fdes(data, eh_frame)
    if len(extents) < 100000:
        raise AssertionError('implausible FDE count from .eh_frame: %d' % len(extents))
    containing = [item for item in extents if item[0] <= REFERENCE_VA < item[1]]
    if len(containing) != 1:
        raise AssertionError('expected exactly one FDE containing 0x%x, found %d' % (REFERENCE_VA, len(containing)))
    fde_start, fde_end = containing[0]
    if (fde_start, fde_end) != (FDE_START, FDE_END):
        raise AssertionError('FDE extent is [0x%x, 0x%x), pinned [0x%x, 0x%x)' % (fde_start, fde_end, FDE_START, FDE_END))

    after = require_digest(sha256_file(TARGET), 'post-analysis')
    if after != before:
        raise AssertionError('target digest changed during analysis')

    derived = {
        'target_sha256': before,
        'target_size_bytes': len(data),
        'token': TOKEN.decode('ascii'),
        'token_va': '0x%x' % TOKEN_VA,
        'token_section': '.rodata',
        'token_nul_terminated': True,
        'token_occurrences_in_rodata': occurrences,
        'reference_va': '0x%x' % REFERENCE_VA,
        'reference_bytes_hex': observed.hex(),
        'reference_instruction_length': INSTRUCTION_LENGTH,
        'reference_displacement': displacement,
        'reference_target_va': '0x%x' % target_va,
        'direct_reference_count': len(references),
        'fde_start': '0x%x' % fde_start,
        'fde_end': '0x%x' % fde_end,
        'fde_size_bytes': fde_end - fde_start,
        'reference_offset_in_fde': REFERENCE_VA - fde_start,
        'fde_containing_count': len(containing),
        'fde_count': len(extents),
        'captured_code_executed': False,
    }
    expected = dict(METADATA)
    expected.update(derived)

    recorded = load_evidence()
    compare(recorded, expected)
    corruption_controls(expected)

    print(json.dumps({'derived': derived, 'packet': str(EVIDENCE.relative_to(ROOT))}, indent=2, sort_keys=True))
    print('OK: node #115 CLI literal info -> reference 0x%x -> FDE [0x%x, 0x%x)' % (REFERENCE_VA, fde_start, fde_end))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
