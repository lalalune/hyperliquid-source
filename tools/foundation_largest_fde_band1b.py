#!/usr/bin/env python3
'''Node #115 RE-001 committed checker for packet RE-001-node115-largest-fde-band1b.

Question: which complete FDE is the largest whose entry lies in the .text band
0x1b00000..0x2000000, and what are its exact extent and body digest?

Reads artifacts/node/115/hl-node in place; the pinned target is never executed,
copied or modified. Every recorded value is re-derived from its bytes and
compared with the constants below. The leading 160 window bytes match the
length used by the focused proof, so the packet excerpts and this checker
agree on one head length.

One validated identity reader covers the whole family: the ELF header and
section table, the CIE/FDE record stream (LEB128, DW_EH_PE encodings,
augmentation data) and the derived facts are all read through the exact
grammars below, never token-scraped, substring-matched or type-aliased.
'''

from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

TARGET_REL = Path('artifacts') / 'node' / '115' / 'hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
BAND_LO = 0x1B00000
BAND_HI = 0x2000000
BAND_FDE_COUNT = 3437
TEXT_VA = 0x1419300
TEXT_OFFSET = 0x1418300
TEXT_SIZE = 83719936
EH_VA = 0xCA6ED8
EH_OFFSET = 0xCA6ED8
EH_SIZE = 7803772
CIE_COUNT = 3
FDE_COUNT = 135313
CHOSEN_START = 0x1D7F620
CHOSEN_END = 0x1D9243F
CHOSEN_BYTES = 77343
CHOSEN_FILE_OFFSET = 0x1D7E620
CHOSEN_SHA256 = '7183b9de5bf56bb92e9ac042d79d2bae620eaad91c549e5ef9601b575b605bc2'
FDE_RECORD_OFFSET = 0x408068
CIE_RECORD_OFFSET = 0x39672C
CIE_AUGMENTATION = 'zPLR'
CIE_FDE_ENCODING = 0x1B
HEAD_BYTES = 160
HEAD_HEX = (
    '55 41 57 41 56 41 55 41 54 53 48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 '
    '48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 48 81 ec 00 10 00 00 48 c7 04 '
    '24 00 00 00 00 48 81 ec 00 10 00 00 48 c7 04 24 00 00 00 00 48 81 ec 00 10 '
    '00 00 48 c7 04 24 00 00 00 00 48 81 ec d8 0d 00 00 48 89 bc 24 88 00 00 00 '
    '48 b8 00 00 00 00 00 00 00 80 48 89 b4 24 20 05 00 00 c6 84 24 28 05 00 00 '
    '01 48 c7 84 24 20 43 00 00 02 00 00 00 48 89 84 24 b8 01 00 00 48 89 84 24 '
    'd0 01 00 00 48 89 84 24 e0 2d'
)
FRAMES_LINE = (
    '010aef40 0000006c 0039672c FDE cie=0039672c '
    'pc=0000000001d7f620..0000000001d9243f'
)
CANDIDATES = (
    (0x1D7F620, 0x1D9243F, 77343, '7183b9de5bf56bb92e9ac042d79d2bae620eaad91c549e5ef9601b575b605bc2'),
    (0x1D793E0, 0x1D7F619, 25145, 'b61907d78b96b2451f187bebbc48e32745b259fd8921bc0d28b1938f819ab1c2'),
    (0x1BEB080, 0x1BF03EB, 21355, '85c3db1daf89c42beba525091139f13c9a45a8ad8849c3694406c04d28b43850'),
    (0x1C14A50, 0x1C19BD5, 20869, '4ff2702e4e47268f5b971bbe44bff19a9cb559468ee2d555a483c572b105533f'),
    (0x1C1E610, 0x1C23558, 20296, '8477bbf45c0e169511f7b2e7636436048823b98b39df4e6b23d24e87133a6ef1'),
    (0x1F5E410, 0x1F62ECC, 19132, '1389818585a4c12e0c2a852ff75abacfa690577a7057f0506761f9e4abe61d39'),
    (0x1E7A3E0, 0x1E7EB37, 18263, 'df6a429f13c852a2906963ac6895c559765f50bc8b51719272bc85dd195f83a0'),
    (0x1E54850, 0x1E58F97, 18247, '7e47475d565ecf25c168155992404dcc779ba06b56c787a075e333cd90f7aaad'),
    (0x1F7E100, 0x1F82681, 17793, '6a8a64a57bd3c13c758bacecab6bdee9cac9d503780013cd0eed4fb0b588f38e'),
    (0x1ED4320, 0x1ED86ED, 17357, 'ddd97f4db968be2e4c7fe76d994086f5c61ef0c9646cbef0d924268d7d705d34'),
)

_MASK64 = (1 << 64) - 1
_EM_X86_64 = 62
_SHT_PROGBITS = 1
_SHT_STRTAB = 3
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
# name -> (type, exact flags) for the sections this checker attests.
_SECTION_IDENTITY = {
    '.text': (_SHT_PROGBITS, _SHF_ALLOC | _SHF_EXECINSTR),
    '.eh_frame': (_SHT_PROGBITS, _SHF_ALLOC),
}
_RAW_SIZES = {0x02: 2, 0x0A: 2, 0x03: 4, 0x0B: 4, 0x00: 8, 0x04: 8, 0x0C: 8}
_RAW_CODES = {0x02: '<H', 0x0A: '<h', 0x03: '<I', 0x0B: '<i',
              0x00: '<Q', 0x04: '<Q', 0x0C: '<q'}
_AUGMENTATION = re.compile(r'^(?:|z[PLRS]+)$')


def _exact_bytes(data, what):
    if not (type(data) is bytes):
        raise AssertionError(what + ' is not exact bytes')
    return data


def _exact_int(value, what):
    if not (type(value) is int):
        raise AssertionError(what + ' is not an exact integer')
    return value


def _exact_qword(value, what):
    _exact_int(value, what)
    if not (0 <= value <= _MASK64):
        raise AssertionError(what + ' is not a qword address')
    return value


def hexs(data):
    _exact_bytes(data, 'hex input')
    return ' '.join('{:02x}'.format(byte) for byte in data)


def _encode_uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_sleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _leb(buf, pos, signed, what):
    _exact_bytes(buf, what + ' input')
    _exact_int(pos, what + ' offset')
    if not (0 <= pos < len(buf)):
        raise AssertionError('truncated ' + what)
    result = 0
    shift = 0
    cursor = pos
    while True:
        if not (cursor < len(buf)):
            raise AssertionError('truncated ' + what)
        byte = buf[cursor]
        cursor += 1
        if not (cursor - pos <= 10):
            raise AssertionError(what + ' too long')
        result |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            break
    if signed and byte & 0x40:
        result -= 1 << shift
    if not (-_MASK64 - 1 <= result <= _MASK64):
        raise AssertionError(what + ' overflows 64 bits')
    canonical = _encode_sleb(result) if signed else _encode_uleb(result)
    if not (buf[pos:cursor] == canonical):
        raise AssertionError('non-canonical ' + what)
    return result, cursor


def uleb(buf, pos):
    return _leb(buf, pos, False, 'ULEB128')


def sleb(buf, pos):
    return _leb(buf, pos, True, 'SLEB128')


def read_raw(buf, pos, fmt):
    _exact_bytes(buf, 'encoded value input')
    _exact_int(pos, 'encoded value offset')
    _exact_int(fmt, 'DW_EH_PE format')
    if fmt == 0x01:
        return uleb(buf, pos)
    if fmt == 0x09:
        return sleb(buf, pos)
    if fmt not in _RAW_SIZES:
        raise AssertionError('unsupported DW_EH_PE format 0x{:02x}'.format(fmt & 0xFF))
    size = _RAW_SIZES[fmt]
    if not (0 <= pos and pos + size <= len(buf)):
        raise AssertionError('truncated encoded value')
    return struct.unpack_from(_RAW_CODES[fmt], buf, pos)[0], pos + size


def raw_size(fmt):
    _exact_int(fmt, 'DW_EH_PE format')
    if fmt not in _RAW_SIZES:
        raise AssertionError('variable or unsupported encoding 0x{:02x}'.format(fmt & 0xFF))
    return _RAW_SIZES[fmt]


def _check_encoding(enc, what, allow_indirect, applications):
    _exact_int(enc, what + ' encoding')
    if not (0 <= enc <= 0xFF):
        raise AssertionError(what + ' encoding is not a byte')
    if not (enc != 0xFF):
        raise AssertionError(what + ' encoding is DW_EH_PE_omit')
    if not ((enc & 0x0F) in _RAW_SIZES or (enc & 0x0F) in (0x01, 0x09)):
        raise AssertionError('unsupported {} format 0x{:02x}'.format(what, enc & 0x0F))
    if not ((enc & 0x70) in applications):
        raise AssertionError('unsupported {} application 0x{:02x}'.format(what, enc & 0x70))
    if not (allow_indirect or not enc & 0x80):
        raise AssertionError(what + ' encoding is indirect')
    return enc


def decode_pointer(buf, pos, enc, field_va):
    '''Decode one FDE initial-location pointer: absolute or pc-relative only.'''
    _exact_qword(field_va, 'encoded pointer field address')
    _check_encoding(enc, 'DW_EH_PE', allow_indirect=False,
                    applications=(0x00, 0x10))
    value, pos = read_raw(buf, pos, enc & 0x0F)
    if enc & 0x70 == 0x10:
        value += field_va
    if not (0 <= value <= _MASK64):
        raise AssertionError('encoded pointer outside the address space')
    return value, pos


def read_sections(blob):
    _exact_bytes(blob, 'target bytes')
    if not (len(blob) >= 64):
        raise AssertionError('truncated ELF header')
    if not (blob[:16] == b'\x7fELF\x02\x01\x01\x00\x00' + bytes(7)):
        raise AssertionError('not an exact ELFCLASS64 little-endian System V identity')
    e_type, e_machine, e_version = struct.unpack_from('<HHI', blob, 16)
    if not (e_type in (2, 3)):
        raise AssertionError('not an ET_EXEC/ET_DYN executable')
    if not (e_machine == _EM_X86_64):
        raise AssertionError('not EM_X86_64')
    if not (e_version == 1):
        raise AssertionError('not EV_CURRENT')
    e_flags, = struct.unpack_from('<I', blob, 48)
    if not (e_flags == 0):
        raise AssertionError('unexpected e_flags')
    ehsize, phentsize, _phnum, shentsize, shnum, shstrndx = \
        struct.unpack_from('<HHHHHH', blob, 52)
    if not (ehsize == 64):
        raise AssertionError('unexpected ELF header size')
    if not (phentsize in (0, 56)):
        raise AssertionError('unexpected program header entry size')
    if not (shentsize == 64):
        raise AssertionError('unexpected section header size')
    shoff, = struct.unpack_from('<Q', blob, 0x28)
    if not (shoff > 0 and shoff % 8 == 0):
        raise AssertionError('unexpected section table offset')
    if not (shoff + 64 <= len(blob)):
        raise AssertionError('section table past end of file')

    def raw_entry(index):
        offset = shoff + index * 64
        if not (offset + 64 <= len(blob)):
            raise AssertionError('section table past end of file')
        return struct.unpack_from('<IIQQQQIIQQ', blob, offset)

    first = raw_entry(0)
    if shnum == 0:
        shnum = first[5]
    if shstrndx == 0xFFFF:
        shstrndx = first[6]
    if not (shnum > 0):
        raise AssertionError('no sections')
    if not (shoff + shnum * 64 <= len(blob)):
        raise AssertionError('section table past end of file')
    if not (0 < shstrndx < shnum):
        raise AssertionError('section name table index out of range')
    headers = []
    for index in range(shnum):
        fields = raw_entry(index)
        headers.append({
            'index': index, 'name_offset': fields[0], 'type': fields[1],
            'flags': fields[2], 'addr': fields[3], 'offset': fields[4],
            'size': fields[5], 'link': fields[6], 'info': fields[7],
            'addralign': fields[8], 'entsize': fields[9],
        })
    null = headers[0]
    if not (not (null['name_offset'] or null['type'] or null['flags']
                or null['addr'] or null['offset'] or null['info']
                or null['addralign'] or null['entsize'])):
        raise AssertionError('section 0 is not the null section')
    strtab = headers[shstrndx]
    if not (strtab['type'] == _SHT_STRTAB and not strtab['flags']
            and not strtab['addr'] and not strtab['link']
            and not strtab['info'] and strtab['addralign'] == 1
            and not strtab['entsize']):
        raise AssertionError('section name table has an unexpected identity')
    if not (0 < strtab['size'] and strtab['offset'] + strtab['size'] <= len(blob)):
        raise AssertionError('section name table past end of file')
    names = blob[strtab['offset']:strtab['offset'] + strtab['size']]
    if not (names[:1] == b'\x00' and names[-1:] == b'\x00'):
        raise AssertionError('section name table is not NUL-framed')
    out = {}
    for header in headers:
        if not (header['name_offset'] < len(names)):
            raise AssertionError('section name past name table')
        stop = names.find(b'\x00', header['name_offset'])
        if not (stop >= 0):
            raise AssertionError('unterminated section name')
        raw = names[header['name_offset']:stop]
        if not (all(0x20 <= byte < 0x7F for byte in raw)):
            raise AssertionError('section name is not printable ASCII')
        name = raw.decode('ascii')
        if header['index'] > 0:
            if not (name):
                raise AssertionError('unnamed section past section 0')
        if not (name not in out):
            raise AssertionError('duplicate section name ' + name)
        header['name'] = name
        out[name] = header
    for name in _SECTION_IDENTITY:
        if name in out:
            _validate_section(blob, out[name], name)
    return out


def _validate_section(blob, section, name):
    if not (type(section) is dict and section.get('name') == name):
        raise AssertionError('section is not ' + name)
    want_type, want_flags = _SECTION_IDENTITY[name]
    if not (section.get('type') == want_type):
        raise AssertionError(name + ' has an unexpected section type')
    if not (section.get('flags') == want_flags):
        raise AssertionError(name + ' has unexpected section flags')
    if not (section.get('entsize') == 0):
        raise AssertionError(name + ' carries a stray entry size')
    if not (section.get('link') == 0 and section.get('info') == 0):
        raise AssertionError(name + ' carries a stray link/info')
    align = section.get('addralign')
    if not (type(align) is int and align > 0 and not align & (align - 1)):
        raise AssertionError(name + ' alignment is not a power of two')
    for field in ('addr', 'offset', 'size'):
        _exact_int(section.get(field), name + ' ' + field)
    if not (section['size'] > 0):
        raise AssertionError(name + ' is empty')
    if not (section['addr'] > 0):
        raise AssertionError(name + ' has a null address')
    if not ((section['addr'] - section['offset']) % 4096 == 0):
        raise AssertionError(name + ' address and offset are not page-congruent')
    if not (section['offset'] + section['size'] <= len(blob)):
        raise AssertionError(name + ' extent overruns the target file')
    return section


def parse_cie(body):
    _exact_bytes(body, 'CIE body')
    if not (len(body) >= 6):
        raise AssertionError('truncated CIE')
    if not (body[0:4] == bytes(4)):
        raise AssertionError('CIE id field is not zero')
    version = body[4]
    if not (version in (1, 3)):
        raise AssertionError('unsupported CIE version {}'.format(version))
    end = body.find(b'\x00', 5)
    if not (end >= 0):
        raise AssertionError('unterminated CIE augmentation')
    raw_augmentation = body[5:end]
    if not (all(0x20 <= byte < 0x7F for byte in raw_augmentation)):
        raise AssertionError('CIE augmentation is not printable ASCII')
    augmentation = raw_augmentation.decode('ascii')
    if not (_AUGMENTATION.match(augmentation)):
        raise AssertionError('unsupported CIE augmentation {!r}'.format(augmentation))
    if not (len(set(augmentation[1:])) == len(augmentation[1:])):
        raise AssertionError('duplicate CIE augmentation {!r}'.format(augmentation))
    pos = end + 1
    code_align, pos = uleb(body, pos)
    if not (code_align > 0):
        raise AssertionError('CIE code alignment factor is zero')
    data_align, pos = sleb(body, pos)
    if not (data_align != 0):
        raise AssertionError('CIE data alignment factor is zero')
    if version == 1:
        if not (pos < len(body)):
            raise AssertionError('truncated CIE return register')
        return_register = body[pos]
        pos += 1
    else:
        return_register, pos = uleb(body, pos)
    info = {
        'version': version,
        'augmentation': augmentation,
        'code_align': code_align,
        'data_align': data_align,
        'return_register': return_register,
        'lsda_encoding': None,
        'fde_encoding': None,
        'personality': None,
    }
    if augmentation.startswith('z'):
        aug_len, pos = uleb(body, pos)
        aug_data = body[pos:pos + aug_len]
        if not (len(aug_data) == aug_len):
            raise AssertionError('truncated CIE augmentation data')
        cursor = 0
        for char in augmentation[1:]:
            if char == 'L':
                if not (cursor < aug_len):
                    raise AssertionError('truncated CIE LSDA encoding')
                info['lsda_encoding'] = _check_encoding(
                    aug_data[cursor], 'LSDA', allow_indirect=True,
                    applications=(0x00, 0x10, 0x20, 0x30))
                cursor += 1
            elif char == 'R':
                if not (cursor < aug_len):
                    raise AssertionError('truncated CIE FDE encoding')
                info['fde_encoding'] = _check_encoding(
                    aug_data[cursor], 'FDE', allow_indirect=False,
                    applications=(0x00, 0x10))
                cursor += 1
            elif char == 'P':
                if not (cursor < aug_len):
                    raise AssertionError('truncated CIE personality encoding')
                encoding = _check_encoding(
                    aug_data[cursor], 'personality', allow_indirect=True,
                    applications=(0x00, 0x10, 0x20, 0x30))
                cursor += 1
                size = raw_size(encoding & 0x0F)
                if not (cursor + size <= aug_len):
                    raise AssertionError('truncated CIE personality')
                info['personality'] = (encoding, hexs(aug_data[cursor:cursor + size]))
                cursor += size
            elif char == 'S':
                pass
        if not (cursor == aug_len):
            raise AssertionError('CIE augmentation length mismatch')
    return info


def parse_fde(body, rec_start, body_start, sec_va, cie, cie_off):
    _exact_bytes(body, 'FDE body')
    for value, what in ((rec_start, 'FDE record offset'),
                        (body_start, 'FDE body offset'),
                        (cie_off, 'CIE record offset')):
        _exact_int(value, what)
    _exact_qword(sec_va, '.eh_frame address')
    if not (type(cie) is dict):
        raise AssertionError('CIE is not a record')
    if not (len(body) >= 4):
        raise AssertionError('truncated FDE')
    if not (int.from_bytes(body[0:4], 'little') == body_start - cie_off):
        raise AssertionError('FDE CIE pointer does not name its CIE')
    encoding = cie.get('fde_encoding')
    if not (encoding is not None):
        raise AssertionError('CIE without an FDE pointer encoding')
    _check_encoding(encoding, 'FDE', allow_indirect=False,
                    applications=(0x00, 0x10))
    field_va = sec_va + rec_start + 8
    start, pos = decode_pointer(body, 4, encoding, field_va)
    span, pos = read_raw(body, pos, encoding & 0x0F)
    if not (span > 0):
        raise AssertionError('FDE extent is empty or negative')
    if not (start > 0 and start + span <= _MASK64 + 1):
        raise AssertionError('FDE extent outside the address space')
    lsda = None
    augmentation = cie.get('augmentation')
    if not (type(augmentation) is str and _AUGMENTATION.match(augmentation)):
        raise AssertionError('CIE augmentation is not a validated identity')
    if augmentation.startswith('z'):
        aug_len, pos = uleb(body, pos)
        aug_data = body[pos:pos + aug_len]
        if not (len(aug_data) == aug_len):
            raise AssertionError('truncated FDE augmentation data')
        lsda_encoding = cie.get('lsda_encoding')
        if lsda_encoding is None:
            if not (aug_len == 0):
                raise AssertionError('FDE augmentation data without an LSDA encoding')
        else:
            _check_encoding(lsda_encoding, 'LSDA', allow_indirect=True,
                            applications=(0x00, 0x10, 0x20, 0x30))
            value, used = read_raw(aug_data, 0, lsda_encoding & 0x0F)
            if not (used == aug_len):
                raise AssertionError('FDE augmentation data is not exactly the LSDA pointer')
            # A stored zero is the null pointer: it is never rebased and
            # means the FDE has no LSDA.
            if value != 0 and lsda_encoding & 0x70 == 0x10:
                value += sec_va + body_start + pos
            if not (0 <= value <= _MASK64):
                raise AssertionError('LSDA pointer outside the address space')
            lsda = value or None
    return {
        'start': start,
        'end': start + span,
        'range': span,
        'record_offset': rec_start,
        'body_offset': body_start,
        'cie_record_offset': cie_off,
        'cie': cie,
        'lsda': lsda,
    }


def _record_body(section_bytes, offset, what):
    _exact_bytes(section_bytes, what + ' record input')
    _exact_int(offset, what + ' record offset')
    if not (offset % 4 == 0):
        raise AssertionError(what + ' record is not 4-byte aligned')
    if not (0 <= offset and offset + 4 <= len(section_bytes)):
        raise AssertionError(what + ' record header outside .eh_frame')
    length = int.from_bytes(section_bytes[offset:offset + 4], 'little')
    if not (length != 0xFFFFFFFF):
        raise AssertionError('DWARF64 ' + what + ' record is unsupported')
    if not (length >= 4 and length % 4 == 0):
        raise AssertionError('unsupported ' + what + ' record length {}'.format(length))
    body = section_bytes[offset + 4:offset + 4 + length]
    if not (len(body) == length):
        raise AssertionError('truncated .eh_frame record at 0x{:x}'.format(offset))
    return body, length


def parse_eh_frame(section_bytes, section_va):
    _exact_bytes(section_bytes, '.eh_frame bytes')
    _exact_qword(section_va, '.eh_frame address')
    cies = {}
    fdes = []
    pos = 0
    total = len(section_bytes)
    while pos + 4 <= total:
        rec_start = pos
        length = int.from_bytes(section_bytes[pos:pos + 4], 'little')
        if length == 0:
            if not (not any(section_bytes[pos:])):
                raise AssertionError('non-zero bytes after the .eh_frame terminator')
            pos = total
            break
        body, length = _record_body(section_bytes, rec_start, '.eh_frame')
        body_start = rec_start + 4
        cie_ptr = int.from_bytes(body[0:4], 'little')
        if cie_ptr == 0:
            if not (rec_start not in cies):
                raise AssertionError('duplicate CIE record')
            cies[rec_start] = parse_cie(body)
        else:
            cie_off = body_start - cie_ptr
            if not (0 <= cie_off < rec_start and cie_off in cies):
                raise AssertionError('FDE at 0x{:x} references unknown CIE 0x{:x}'.format(rec_start, cie_off))
            fdes.append(parse_fde(body, rec_start, body_start, section_va,
                                  cies[cie_off], cie_off))
        pos = body_start + length
    if not (not any(section_bytes[pos:])):
        raise AssertionError('trailing bytes in .eh_frame')
    return cies, fdes


def parse_record_at(section_bytes, section_va, cies, offset):
    _exact_bytes(section_bytes, '.eh_frame bytes')
    _exact_qword(section_va, '.eh_frame address')
    _exact_int(offset, 'record offset')
    if not (type(cies) is dict):
        raise AssertionError('CIE table is not a record')
    body, length = _record_body(section_bytes, offset, 'record')
    cie_ptr = int.from_bytes(body[0:4], 'little')
    if not (cie_ptr != 0):
        raise AssertionError('record at 0x{:x} is a CIE, not an FDE'.format(offset))
    cie_off = offset + 4 - cie_ptr
    if not (0 <= cie_off < offset and cie_off in cies):
        raise AssertionError('unknown CIE 0x{:x} for record at 0x{:x}'.format(cie_off, offset))
    record = parse_fde(body, offset, offset + 4, section_va, cies[cie_off], cie_off)
    return record, 4 + length


def analyze(blob):
    '''Re-derive the recorded facts from the pinned bytes; return (facts, context).'''
    _exact_bytes(blob, 'target bytes')
    digest = hashlib.sha256(blob).hexdigest()
    if not (digest == TARGET_SHA256):
        raise AssertionError('target digest mismatch: {}'.format(digest))
    if not (len(blob) == TARGET_SIZE):
        raise AssertionError('target size mismatch: {}'.format(len(blob)))
    sections = read_sections(blob)
    if not ('.text' in sections and '.eh_frame' in sections):
        raise AssertionError('missing required sections')
    text = _validate_section(blob, sections['.text'], '.text')
    eh = _validate_section(blob, sections['.eh_frame'], '.eh_frame')
    if not ((text['addr'], text['offset'], text['size']) == (TEXT_VA, TEXT_OFFSET, TEXT_SIZE)):
        raise AssertionError("(text['addr'], text['offset'], text['size']) == (TEXT_VA, TEXT_OFFSET, TEXT_SIZE)")
    if not ((eh['addr'], eh['offset'], eh['size']) == (EH_VA, EH_OFFSET, EH_SIZE)):
        raise AssertionError("(eh['addr'], eh['offset'], eh['size']) == (EH_VA, EH_OFFSET, EH_SIZE)")
    sec = blob[eh['offset']:eh['offset'] + eh['size']]
    if not (len(sec) == eh['size']):
        raise AssertionError('truncated .eh_frame section')
    cies, fdes = parse_eh_frame(sec, eh['addr'])
    band = [f for f in fdes if BAND_LO <= f['start'] < BAND_HI and f['range'] > 0]
    usable = [f for f in band if f['start'] >= text['addr']
              and f['end'] <= text['addr'] + text['size']]
    if not (len(usable) >= 10):
        raise AssertionError('fewer than ten complete in-.text FDEs in the band')
    usable.sort(key=lambda f: (-f['range'], f['start']))
    chosen = usable[0]
    code_off = text['offset'] + (chosen['start'] - text['addr'])
    code = blob[code_off:code_off + chosen['range']]
    if not (len(code) == chosen['range']):
        raise AssertionError('window outside the pinned target')
    record, record_bytes = parse_record_at(sec, eh['addr'], cies, FDE_RECORD_OFFSET)
    if not ((record['start'], record['end']) == (chosen['start'], chosen['end'])):
        raise AssertionError('record at 0x{:x} is not the chosen FDE'.format(FDE_RECORD_OFFSET))
    if not (chosen['record_offset'] == FDE_RECORD_OFFSET):
        raise AssertionError('chosen FDE record is not the recorded record')
    if not (chosen['cie_record_offset'] == CIE_RECORD_OFFSET):
        raise AssertionError('chosen CIE record is not the recorded record')
    frames_line = '{:08x} {:08x} {:08x} FDE cie={:08x} pc={:016x}..{:016x}'.format(
        eh['offset'] + chosen['record_offset'], record_bytes,
        chosen['cie_record_offset'], chosen['cie_record_offset'],
        chosen['start'], chosen['end'])
    facts = {
        'target_sha256': digest,
        'target_size': len(blob),
        'text': {'va': text['addr'], 'offset': text['offset'], 'size': text['size']},
        'eh_frame': {'va': eh['addr'], 'offset': eh['offset'], 'size': eh['size']},
        'cie_count': len(cies),
        'fde_count': len(fdes),
        'band': [BAND_LO, BAND_HI],
        'band_fde_count': len(band),
        'chosen': {
            'start': chosen['start'],
            'end': chosen['end'],
            'bytes': chosen['range'],
            'file_offset': code_off,
            'sha256': hashlib.sha256(code).hexdigest(),
            'fde_record_offset': chosen['record_offset'],
            'cie_record_offset': chosen['cie_record_offset'],
            'cie_augmentation': chosen['cie']['augmentation'],
            'cie_fde_encoding': chosen['cie']['fde_encoding'],
        },
        'frames_line': frames_line,
        'head_hex': hexs(code[:HEAD_BYTES]),
        'candidates': [
            {
                'start': f['start'],
                'end': f['end'],
                'bytes': f['range'],
                'sha256': hashlib.sha256(
                    blob[text['offset'] + (f['start'] - text['addr']):
                         text['offset'] + (f['end'] - text['addr'])]).hexdigest(),
            }
            for f in usable[:10]
        ],
    }
    context = {'fdes': fdes, 'cies': cies, 'record_bytes': record_bytes}
    return facts, context


def _expected_facts():
    return {
        'target_sha256': TARGET_SHA256,
        'target_size': TARGET_SIZE,
        'text': {'va': TEXT_VA, 'offset': TEXT_OFFSET, 'size': TEXT_SIZE},
        'eh_frame': {'va': EH_VA, 'offset': EH_OFFSET, 'size': EH_SIZE},
        'cie_count': CIE_COUNT,
        'fde_count': FDE_COUNT,
        'band': [BAND_LO, BAND_HI],
        'band_fde_count': BAND_FDE_COUNT,
        'chosen': {
            'start': CHOSEN_START,
            'end': CHOSEN_END,
            'bytes': CHOSEN_BYTES,
            'file_offset': CHOSEN_FILE_OFFSET,
            'sha256': CHOSEN_SHA256,
            'fde_record_offset': FDE_RECORD_OFFSET,
            'cie_record_offset': CIE_RECORD_OFFSET,
            'cie_augmentation': CIE_AUGMENTATION,
            'cie_fde_encoding': CIE_FDE_ENCODING,
        },
        'frames_line': FRAMES_LINE,
        'head_hex': HEAD_HEX,
        'candidates': [
            {'start': start, 'end': end, 'bytes': size, 'sha256': digest}
            for start, end, size, digest in CANDIDATES
        ],
    }


def _strict_equal(actual, expected, path='facts'):
    if not (type(actual) is type(expected)):
        raise AssertionError('{} type mismatch: {!r} != {!r}'.format(path, actual, expected))
    if isinstance(expected, dict):
        if not (set(actual) == set(expected)):
            raise AssertionError('{} keys mismatch: {!r} != {!r}'.format(
                path, sorted(actual), sorted(expected)))
        for key in expected:
            _strict_equal(actual[key], expected[key], '{}.{}'.format(path, key))
    elif isinstance(expected, list):
        if not (len(actual) == len(expected)):
            raise AssertionError(path + ' length mismatch')
        for index, (saved, derived) in enumerate(zip(actual, expected)):
            _strict_equal(saved, derived, '{}[{}]'.format(path, index))
    else:
        if not (actual == expected):
            raise AssertionError('{} mismatch: {!r} != {!r}'.format(path, actual, expected))
    return True


def window_bytes(blob, facts):
    _exact_bytes(blob, 'target bytes')
    _strict_equal(facts, _expected_facts())
    start = facts['text']['offset'] + (facts['chosen']['start'] - facts['text']['va'])
    if not (start == facts['chosen']['file_offset']):
        raise AssertionError('window offset mismatch')
    window = blob[start:start + facts['chosen']['bytes']]
    if not (len(window) == facts['chosen']['bytes']):
        raise AssertionError('window outside the pinned target')
    if not (hashlib.sha256(window).hexdigest() == facts['chosen']['sha256']):
        raise AssertionError('window digest mismatch')
    return window


def check(facts):
    return _strict_equal(facts, _expected_facts())


def corruption_controls(blob, facts, context):
    _exact_bytes(blob, 'target bytes')
    check(facts)
    if not (type(context) is dict and set(context) == {'fdes', 'cies', 'record_bytes'}):
        raise AssertionError('context is not the recorded record')
    fdes = context['fdes']
    if not (type(fdes) is list and type(context['cies']) is dict):
        raise AssertionError('context stream is not a validated record')
    for fde in fdes:
        if not (type(fde) is dict):
            raise AssertionError('FDE is not a record')
        for key in ('start', 'end', 'range'):
            _exact_int(fde.get(key), 'FDE ' + key)
        if not (fde['end'] - fde['start'] == fde['range'] > 0):
            raise AssertionError('FDE extent mismatch')
    clipped = [f for f in fdes if BAND_LO <= f['start'] < CHOSEN_START and f['range'] > 0]
    if not (len(clipped) != BAND_FDE_COUNT):
        raise AssertionError('band-boundary control failed')
    fake = [dict(f, range=(1 if f['start'] == CHOSEN_START else f['range']))
            for f in fdes if BAND_LO <= f['start'] < BAND_HI and f['range'] > 0]
    fake.sort(key=lambda f: (-f['range'], f['start']))
    if not (fake[0]['start'] != CHOSEN_START):
        raise AssertionError('extent control failed')
    mutated = bytearray(window_bytes(blob, facts))
    mutated[len(mutated) // 2] ^= 0xFF
    if not (hashlib.sha256(bytes(mutated)).hexdigest() != CHOSEN_SHA256):
        raise AssertionError('body-mutation control failed')
    tampered = FRAMES_LINE.replace('010aef40', '010aef41', 1)
    if not (tampered != FRAMES_LINE):
        raise AssertionError('frames-row control is inert')
    if not (facts['frames_line'] != tampered):
        raise AssertionError('frames-row control failed')
    if not (context['record_bytes'] == 0x6C):
        raise AssertionError('FDE record byte count mismatch')


def main():
    repo = Path(__file__).resolve().parents[1]
    target = repo / TARGET_REL
    if not (target.is_file()):
        raise AssertionError('missing pinned target {}'.format(target))
    blob = target.read_bytes()
    facts, context = analyze(blob)
    check(facts)
    corruption_controls(blob, facts, context)
    print('target {} bytes {} sha256 {}'.format(
        target, len(blob), facts['target_sha256']))
    print('band 0x{:x}..0x{:x} holds {} FDEs'.format(
        BAND_LO, BAND_HI, facts['band_fde_count']))
    print('chosen pc=0x{:x}..0x{:x} bytes={} file_offset=0x{:x} sha256={}'.format(
        facts['chosen']['start'], facts['chosen']['end'], facts['chosen']['bytes'],
        facts['chosen']['file_offset'], facts['chosen']['sha256']))
    print('frames row: {}'.format(facts['frames_line']))
    print('head bytes: {}'.format(facts['head_hex']))
    print('largest-fde-band1b checker OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
