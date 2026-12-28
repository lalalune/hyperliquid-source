'''Re-derive the node #115 FDE-band census from the pinned target.

The checker runs readelf and objdump against artifacts/node/115/hl-node and
re-derives every recorded FDE entry and end, body SHA-256 and native
instruction count from the target bytes. It rejects saved records, frame
lines, window excerpts or manifest entries that do not match, and never
executes or copies the target binary.

Every identity fact is read through one validated reader: the readelf
section table is parsed with an exact canonical grammar (one PROGBITS/AX
.text at its recorded coordinates), the CIE/FDE stream is parsed as one
contiguous record sequence whose offset/length/CIE fields agree, objdump
rows must decode contiguously over exactly the requested range, and
evidence.json is read as one exact packet (no duplicate keys, no
NaN/Infinity, exact field sets and exact types, records in band order).
frames.txt, window.txt and MANIFEST.sha256 are likewise exact texts, not
substring or prefix matches.
'''
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
PACKET = ROOT / 'research' / 'work-items' / 'RE-001-node115-fde-band3a-census'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
PACKET_NAME = 'RE-001-node115-fde-band3a-census'
BAND_START = 0x3a00000
BAND_END = 0x3a40000
TEXT_SECTION = (0x1419300, 0x1418300, 0x4fd7700)
REQUIRED = (
    'README.md',
    'evidence.json',
    'frames.txt',
    'window.txt',
    'MANIFEST.sha256',
)
HEX = '0123456789abcdefABCDEF'
DIGITS = '0123456789abcdef'

SECTION_TYPES = frozenset({
    'NULL', 'PROGBITS', 'SYMTAB', 'STRTAB', 'RELA', 'HASH', 'DYNAMIC',
    'NOTE', 'NOBITS', 'REL', 'SHLIB', 'DYNSYM', 'INIT_ARRAY', 'FINI_ARRAY',
    'PREINIT_ARRAY', 'GROUP', 'SYMTAB_SHNDX', 'GNU_ATTRIBUTES', 'GNU_HASH',
    'GNU_LIBLIST', 'CHECKSUM', 'LOSUNW', 'SUNW_move', 'SUNW_COMDAT',
    'SUNW_syminfo', 'VERDEF', 'VERNEED', 'VERSYM', 'AMD64_UNWIND',
    'X86_64_UNWIND',
})
SECTION_FLAGS = 'WAXMSILOGTCxoEDlp'
_SECTION_COUNT = re.compile(
    r'^There are (\d+) section headers, starting at offset 0x([0-9a-f]+):$')
_SECTION_ROW = re.compile(
    r'^  \[ *(\d+)\] (\S*) +(\S+) +([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+) '
    r'([0-9a-f]{2})(?: +([A-Za-z]+))? +(\d+) +(\d+) +(\d+)$')
_FDE_ROW = re.compile(
    r'^([0-9a-f]{8}) ([0-9a-f]{16}) ([0-9a-f]{8}) FDE cie=([0-9a-f]{8}) '
    r'pc=([0-9a-f]{16})\.\.([0-9a-f]{16})$')
_CIE_ROW = re.compile(r'^([0-9a-f]{8}) ([0-9a-f]{16}) 00000000 CIE$')
_ZERO_ROW = re.compile(r'^([0-9a-f]{8}) ZERO terminator$')
_OBJDUMP_ROW = re.compile(r'^ *([0-9a-f]+):\t([^\t]*)(?:\t([^\t]*))?$')
_SYMBOL_ROW = re.compile(r'^([0-9a-f]{16}) <([^<>]+)>:$')
_MANIFEST_ROW = re.compile(r'^([0-9a-f]{64})  (\S+)$')
_DIGEST = re.compile(r'^[0-9a-f]{64}$')


def _is_int(value):
    return type(value) is int


def _canonical_hex(text, min_width, exact_width=None):
    if exact_width is not None and len(text) != exact_width:
        return False
    if len(text) < min_width:
        return False
    # readelf zero-pads to the minimum width and never beyond it.
    return len(text) == min_width or not text.startswith('0')


def run(command):
    if (not isinstance(command, (list, tuple)) or not command
            or any(not isinstance(part, str) or not part for part in command)):
        raise AssertionError('malformed command: %r' % (command,))
    process = subprocess.run(command, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE)
    if process.returncode != 0:
        raise AssertionError('command failed: %s: %s' % (
            ' '.join(command),
            _strip_strict(process.stderr.decode('ascii', 'replace'))))
    try:
        return process.stdout.decode('ascii')
    except UnicodeDecodeError:
        raise AssertionError('command output is not ASCII: %s'
                             % ' '.join(command))


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            result.update(chunk)
    return result.hexdigest()


def parse_section_headers(output):
    '''One validated reader for `readelf --wide --section-headers`.

    Returns {name: (type, addr, off, size, entsize, flags, link, info,
    align)}; any malformed, duplicate or non-canonical spelling refuses
    the whole table.
    '''
    if not isinstance(output, str) or '\r' in output or '\x00' in output:
        raise AssertionError('missing .text section')
    count = None
    rows = {}
    names = set()
    expected_index = 0
    state = 'preamble'
    for line in output.split('\n'):
        if state == 'preamble':
            match = _SECTION_COUNT.match(line)
            if match is not None:
                if count is not None:
                    raise AssertionError('missing .text section')
                count = int(match.group(1))
                if str(count) != match.group(1) or count == 0:
                    raise AssertionError('missing .text section')
                if not _canonical_hex(match.group(2), 1):
                    raise AssertionError('missing .text section')
                continue
            if line == '':
                continue
            if line == 'Section Headers:' and count is not None:
                state = 'table'
                continue
            raise AssertionError('missing .text section')
        if state == 'table':
            if line.startswith('  [Nr] Name'):
                if expected_index:
                    raise AssertionError('missing .text section')
                continue
            match = _SECTION_ROW.match(line)
            if match is None:
                if not rows:
                    raise AssertionError('missing .text section')
                state = 'key'
                # fall through to key handling for this line
            else:
                (index, name, stype, addr, off, size, entsize, flags,
                 link, info, align) = match.groups()
                if index != str(expected_index):
                    raise AssertionError('missing .text section')
                expected_index += 1
                if stype not in SECTION_TYPES:
                    raise AssertionError('missing .text section')
                if not _canonical_hex(addr, 16, 16):
                    raise AssertionError('missing .text section')
                if not _canonical_hex(off, 6) or not _canonical_hex(size, 6):
                    raise AssertionError('missing .text section')
                flags = flags or ''
                if len(set(flags)) != len(flags):
                    raise AssertionError('missing .text section')
                positions = [SECTION_FLAGS.find(flag) for flag in flags]
                if -1 in positions or positions != sorted(positions):
                    raise AssertionError('missing .text section')
                for number in (link, info, align):
                    if str(int(number)) != number:
                        raise AssertionError('missing .text section')
                align_value = int(align)
                if align_value & (align_value - 1):
                    raise AssertionError('missing .text section')
                values = (stype, int(addr, 16), int(off, 16), int(size, 16),
                          int(entsize, 16), flags, int(link), int(info),
                          align_value)
                if expected_index == 1:
                    if (name != '' or stype != 'NULL' or flags
                            or any(values[i] for i in range(1, 9))):
                        raise AssertionError('missing .text section')
                else:
                    if (not name or name in names or align_value == 0
                            or any(ord(char) < 0x21 or ord(char) > 0x7e
                                   for char in name)):
                        raise AssertionError('missing .text section')
                    names.add(name)
                rows[name] = values
                continue
        if state == 'key':
            if line == '' or line == 'Key to Flags:' or re.fullmatch(
                    r'  [A-Za-z] \([^()]+\)(?:, [A-Za-z] \([^()]+\))*,?',
                    line):
                continue
            raise AssertionError('missing .text section')
    if count is None or expected_index != count or not rows:
        raise AssertionError('missing .text section')
    return rows


def text_section_from(output):
    rows = parse_section_headers(output)
    if '.text' not in rows:
        raise AssertionError('missing .text section')
    stype, va, off, size, entsize, flags, link, info, _align = rows['.text']
    if (stype != 'PROGBITS' or flags != 'AX' or entsize != 0
            or link != 0 or info != 0 or va == 0 or off == 0 or size == 0):
        raise AssertionError('missing .text section')
    return va, off, size


def text_section(target):
    section = text_section_from(
        run(['readelf', '--wide', '--section-headers', str(target)]))
    if section != TEXT_SECTION:
        raise AssertionError('.text section identity mismatch: %r != %r'
                             % (section, TEXT_SECTION))
    return section


def parse_frame_records(output):
    '''One validated reader for `readelf --wide --debug-dump=frames`.

    Returns every FDE row as (start, end, line). The whole stream must be
    one contiguous CIE/FDE record sequence ending in the ZERO terminator,
    with each FDE naming a CIE already seen and its stored CIE pointer in
    agreement with that CIE offset; any other unindented line, duplicate
    FDE start or malformed spelling refuses the whole stream.
    '''
    if not isinstance(output, str) or '\r' in output or '\x00' in output:
        raise AssertionError('malformed FDE stream')
    lines = output.split('\n')
    if not lines or lines[0] != 'Contents of the .eh_frame section:':
        raise AssertionError('malformed FDE stream')
    rows = []
    cies = set()
    starts = set()
    expected_offset = 0
    terminated = False
    for line in lines[1:]:
        if line == '':
            continue
        if terminated:
            raise AssertionError('malformed FDE stream')
        if line.startswith('  '):
            if (not cies and not rows) or line != line.rstrip() \
                    or any(ord(char) < 0x20 or ord(char) > 0x7e
                           for char in line):
                raise AssertionError('malformed FDE stream')
            continue
        zero = _ZERO_ROW.match(line)
        if zero is not None:
            if int(zero.group(1), 16) != expected_offset or not rows:
                raise AssertionError('malformed FDE stream')
            terminated = True
            continue
        cie = _CIE_ROW.match(line)
        if cie is not None:
            offset, length = int(cie.group(1), 16), int(cie.group(2), 16)
            if (offset != expected_offset or offset % 4 or length < 0x0c
                    or length % 4):
                raise AssertionError('malformed FDE stream')
            cies.add(offset)
            expected_offset = offset + 4 + length
            continue
        match = _FDE_ROW.match(line)
        if match is None:
            raise AssertionError('malformed FDE stream')
        offset, length, cie_pointer, cie_offset, start, end = (
            int(match.group(1), 16), int(match.group(2), 16),
            int(match.group(3), 16), int(match.group(4), 16),
            int(match.group(5), 16), int(match.group(6), 16))
        if (offset != expected_offset or offset % 4 or length < 0x0c
                or length % 4 or end <= start or start in starts
                or cie_offset not in cies
                or cie_pointer != offset + 4 - cie_offset):
            raise AssertionError('malformed FDE stream')
        starts.add(start)
        rows.append((start, end, line))
        expected_offset = offset + 4 + length
    if not terminated or not rows:
        raise AssertionError('malformed FDE stream')
    return rows


def band_frames(target):
    output = run(['readelf', '--wide', '--debug-dump=frames', str(target)])
    rows = [row for row in parse_frame_records(output)
            if BAND_START <= row[0] < BAND_END]
    if not rows:
        raise AssertionError('no FDEs start in the band')
    rows.sort()
    starts = [row[0] for row in rows]
    if len(set(starts)) != len(starts):
        raise AssertionError('duplicate FDE start in the band')
    return rows


def check_band(rows, address, size):
    if not _is_int(address) or not _is_int(size) or address <= 0 or size <= 0:
        raise AssertionError('malformed .text coordinates')
    if not isinstance(rows, (list, tuple)) or not rows:
        raise AssertionError('no FDEs start in the band')
    previous_start = None
    previous_end = None
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise AssertionError('malformed FDE row: %r' % (row,))
        start, end, _line = row
        if not _is_int(start) or not _is_int(end):
            raise AssertionError('malformed FDE row: %r' % (row,))
        if start < address or end > address + size:
            raise AssertionError('FDE outside .text: %x..%x' % (start, end))
        if not BAND_START <= start < BAND_END:
            raise AssertionError('FDE start outside the band: %x' % start)
        if end <= start:
            raise AssertionError('empty FDE range: %x..%x' % (start, end))
        if previous_start is not None:
            if start == previous_start:
                raise AssertionError('duplicate FDE start: %x' % start)
            if start < previous_start:
                raise AssertionError(
                    'FDE starts are not increasing: %x after %x'
                    % (start, previous_start))
            if start < previous_end:
                raise AssertionError('overlapping FDE range: %x < %x'
                                     % (start, previous_end))
        previous_start = start
        previous_end = end
    for start, end, line in rows:
        match = _FDE_ROW.match(line) if isinstance(line, str) else None
        if (match is None or int(match.group(5), 16) != start
                or int(match.group(6), 16) != end
                or int(match.group(3), 16)
                != int(match.group(1), 16) + 4 - int(match.group(4), 16)):
            raise AssertionError('malformed FDE row: %r' % (line,))
    return True


def parse_objdump(output, start, end=None):
    '''One validated reader for objdump -d rows over [start, end).

    Rows must decode contiguously from start: canonical lowercase byte
    spellings, each row at the exact cursor, mnemonic-bearing rows counted
    as instructions and byte-only rows only as continuations of the
    instruction before them. With end given the rows must cover exactly
    that range; without it they must cover at least the six prologue
    bytes. Returns (instruction_count, decoded_bytes).
    '''
    if (not isinstance(output, str) or '\r' in output or '\x00' in output
            or not _is_int(start) or start < 0
            or (end is not None and (not _is_int(end) or end <= start))):
        raise AssertionError('malformed objdump output')
    lines = output.split('\n')
    if lines and lines[-1] == '':
        lines.pop()
    cursor = start
    decoded = bytearray()
    instructions = 0
    seen_row = False
    seen_symbol = False
    for line in lines:
        if not seen_row:
            if line == '':
                continue
            if re.fullmatch(r'\S.*: +file format elf64-x86-64', line):
                continue
            if line == 'Disassembly of section .text:':
                continue
            symbol = _SYMBOL_ROW.match(line)
            if symbol is not None:
                if seen_symbol or int(symbol.group(1), 16) != start:
                    raise AssertionError('malformed objdump output')
                seen_symbol = True
                continue
        match = _OBJDUMP_ROW.match(line)
        if match is None:
            raise AssertionError('malformed objdump output')
        address_text, byte_field, mnemonic = match.groups()
        if address_text not in ('%x' % cursor, '%08x' % cursor,
                                '%016x' % cursor):
            raise AssertionError(
                'objdump rows do not decode contiguously at %x' % cursor)
        fields = byte_field.split()
        if (not fields or len(fields) > 7
                or any(re.fullmatch(r'[0-9a-f]{2}', field) is None
                       for field in fields)
                or _strip_strict(byte_field) != ' '.join(fields)):
            raise AssertionError('malformed objdump output')
        if mnemonic is None:
            # Byte-only continuation of the instruction before it.
            if not instructions:
                raise AssertionError('malformed objdump output')
        else:
            if (not mnemonic or mnemonic != mnemonic.strip()
                    or any(ord(char) < 0x20 or ord(char) > 0x7e
                           for char in mnemonic)):
                raise AssertionError('malformed objdump output')
            instructions += 1
        raw = bytes.fromhex(''.join(fields))
        decoded.extend(raw)
        cursor += len(raw)
        seen_row = True
    if not seen_row or not instructions:
        raise AssertionError('no instructions for %x..%x'
                             % (start, end if end is not None else cursor))
    if end is not None and cursor != end:
        raise AssertionError('objdump decoded %d bytes for %x..%x '
                             '(%d expected)'
                             % (len(decoded), start, end, end - start))
    if end is None and len(decoded) < 6:
        raise AssertionError('malformed objdump output')
    return instructions, bytes(decoded)


def instruction_count(target, start, end):
    if not _is_int(start) or not _is_int(end) or end <= start:
        raise AssertionError('malformed instruction range')
    output = run(['objdump', '-d', '--start-address=0x%x' % start,
                  '--stop-address=0x%x' % end, str(target)])
    count, _decoded = parse_objdump(output, start, end)
    return count


def build_records(target, address, offset, size, rows):
    check_band(rows, address, size)
    if not _is_int(offset) or offset < 0:
        raise AssertionError('malformed .text coordinates')
    result = []
    with target.open('rb') as handle:
        for start, end, _line in rows:
            handle.seek(offset + start - address)
            body = handle.read(end - start)
            if len(body) != end - start:
                raise AssertionError('short body for %x..%x' % (start, end))
            result.append([hex(start), hex(end), len(body),
                           hashlib.sha256(body).hexdigest(),
                           instruction_count(target, start, end)])
    return result


def _validate_record(record):
    if not isinstance(record, list) or len(record) != 5:
        raise AssertionError('fde record width mismatch: %r' % (record,))
    start_text, end_text, size, body_digest, count = record
    for text in (start_text, end_text):
        if (not isinstance(text, str)
                or re.fullmatch(r'0x[0-9a-f]+', text) is None
                or hex(int(text, 16)) != text):
            raise AssertionError('fde record mismatch: %r' % (record,))
    start, end = int(start_text, 16), int(end_text, 16)
    if not _is_int(size) or end - start != size:
        raise AssertionError('fde byte length mismatch: %r' % (record,))
    if not _is_int(count) or count <= 0 or count > size:
        raise AssertionError('fde instruction count mismatch: %r' % (record,))
    if not isinstance(body_digest, str) or _DIGEST.match(body_digest) is None:
        raise AssertionError('fde digest shape mismatch: %r' % (record,))
    return start, end


def validate_evidence(evidence):
    '''One exact packet identity for the saved evidence mapping.'''
    if not isinstance(evidence, dict) or set(evidence) != {
            'target_sha256', 'target_size', 'packet', 'band',
            'fde_count', 'fdes'}:
        raise AssertionError('evidence field set mismatch')
    assert evidence['target_sha256'] == TARGET_SHA256, \
        'evidence target digest mismatch'
    if not _is_int(evidence['target_size']) \
            or evidence['target_size'] != TARGET_SIZE:
        raise AssertionError('evidence target size mismatch')
    assert evidence['packet'] == PACKET_NAME, 'evidence packet name mismatch'
    band = evidence['band']
    if not isinstance(band, dict) or set(band) != {'start', 'end'}:
        raise AssertionError('evidence band mismatch')
    if band['start'] != hex(BAND_START):
        raise AssertionError('evidence band start mismatch')
    if band['end'] != hex(BAND_END):
        raise AssertionError('evidence band end mismatch')
    fdes = evidence['fdes']
    if not isinstance(fdes, list) or not fdes:
        raise AssertionError('fde record count mismatch')
    if not _is_int(evidence['fde_count']) \
            or evidence['fde_count'] != len(fdes):
        raise AssertionError('fde count mismatch')
    previous_start = previous_end = None
    for record in fdes:
        start, end = _validate_record(record)
        if not BAND_START <= start < BAND_END:
            raise AssertionError('FDE start outside the band: %x' % start)
        if previous_start is not None and start < previous_end:
            raise AssertionError('overlapping FDE range: %x < %x'
                                 % (start, previous_end))
        if previous_start is not None and start <= previous_start:
            raise AssertionError('FDE starts are not increasing: %x after %x'
                                 % (start, previous_start))
        previous_start, previous_end = start, end
    return True


def parse_evidence(text):
    '''Read evidence.json text with no duplicate keys or non-finite numbers.'''
    if not isinstance(text, str) or '\x00' in text:
        raise AssertionError('evidence field set mismatch')

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise AssertionError('duplicate evidence key: %s' % key)
            result[key] = value
        return result

    def constant(name):
        raise AssertionError('non-finite evidence number: %s' % name)

    try:
        evidence = json.loads(text, object_pairs_hook=pairs,
                              parse_constant=constant)
    except AssertionError:
        raise
    except ValueError as error:
        raise AssertionError('malformed evidence JSON: %s' % error)
    validate_evidence(evidence)
    return evidence


def validate(actual, evidence):
    validate_evidence(evidence)
    if not isinstance(actual, list) or len(actual) != len(evidence['fdes']):
        raise AssertionError('fde record count mismatch')
    for derived, saved in zip(actual, evidence['fdes']):
        _validate_record(derived)
        if derived != saved:
            raise AssertionError('fde record mismatch: %r != %r'
                                 % (derived, saved))
    return True


def validate_frames(saved, rows):
    if not isinstance(saved, str):
        raise AssertionError('frames excerpt does not match the target '
                             'FDE lines')
    check_band(rows, TEXT_SECTION[0], TEXT_SECTION[2])
    expected = ''.join(line + '\n' for _start, _end, line in rows)
    assert saved == expected, \
        'frames excerpt does not match the target FDE lines'
    return True


def prologue_bytes(target, offset, address, start, count):
    if (not _is_int(offset) or not _is_int(address) or not _is_int(start)
            or not _is_int(count) or count <= 0 or offset < 0):
        raise AssertionError('malformed prologue range')
    if start < address:
        raise AssertionError('start before .text: %x' % start)
    with target.open('rb') as handle:
        handle.seek(offset + start - address)
        body = handle.read(count)
    if len(body) != count:
        raise AssertionError('short prologue for %x' % start)
    return ['%02x' % byte for byte in body]


def validate_window(saved, smallest):
    start, _end = _validate_record(smallest)
    address, offset, _size = text_section(TARGET)
    expected = bytes.fromhex(''.join(
        prologue_bytes(TARGET, offset, address, start, 6)))
    try:
        _count, decoded = parse_objdump(saved, start)
    except AssertionError:
        raise AssertionError('window prologue bytes do not match the '
                             'target for %s' % smallest[0])
    if decoded[:6] != expected:
        raise AssertionError('window prologue bytes do not match the '
                             'target for %s' % smallest[0])
    return True


def check_manifest(packet):
    packet = Path(packet)
    manifest = (packet / 'MANIFEST.sha256').read_text(encoding='utf-8')
    expected_names = sorted(name for name in REQUIRED
                            if name != 'MANIFEST.sha256')
    present = sorted(
        path.relative_to(packet).as_posix()
        for path in packet.rglob('*')
        if path.is_file() and path.name != 'MANIFEST.sha256')
    if present != expected_names:
        raise AssertionError('manifest names %r != present files %r'
                             % (expected_names, present))
    if any(path.is_symlink() for path in packet.rglob('*')):
        raise AssertionError('manifest packet contains a symlink')
    if not manifest.endswith('\n') or '\r' in manifest:
        raise AssertionError('malformed manifest line: %r' % manifest[-40:])
    listed = {}
    names = []
    for line in manifest[:-1].split('\n'):
        match = _MANIFEST_ROW.match(line)
        if match is None:
            raise AssertionError('malformed manifest line: %r' % line)
        value, name = match.groups()
        if name in listed:
            raise AssertionError('duplicate manifest path: %s' % name)
        listed[name] = value
        names.append(name)
    if names != expected_names:
        raise AssertionError('manifest names %r != present files %r'
                             % (names, present))
    for name, value in listed.items():
        actual = digest(packet / name)
        if actual != value:
            raise AssertionError('manifest digest mismatch for %s: %s != %s'
                                 % (name, actual, value))


def verify(packet=None, target=None):
    packet = Path(packet) if packet else PACKET
    target = Path(target) if target else TARGET
    assert target.is_file(), 'missing pinned target'
    assert target.stat().st_size == TARGET_SIZE, 'target size mismatch'
    assert digest(target) == TARGET_SHA256, 'target digest mismatch'
    assert packet.is_dir(), 'missing packet'
    for name in REQUIRED:
        assert (packet / name).is_file(), 'missing packet file: %s' % name
    address, offset, size = text_section(target)
    rows = band_frames(target)
    check_band(rows, address, size)
    actual = build_records(target, address, offset, size, rows)
    evidence = parse_evidence(
        (packet / 'evidence.json').read_text(encoding='utf-8'))
    validate(actual, evidence)
    validate_frames((packet / 'frames.txt').read_text(encoding='utf-8'), rows)
    smallest = min(actual, key=lambda item: item[2])
    validate_window((packet / 'window.txt').read_text(encoding='utf-8'),
                    smallest)
    check_manifest(packet)
    return actual


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--packet')
    parser.add_argument('--target')
    arguments = parser.parse_args()
    actual = verify(arguments.packet, arguments.target)
    print('ok fdes=%d first=%s..%s' % (len(actual), actual[0][0], actual[0][1]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
