#!/usr/bin/env python3
'''Node #115 .eh_frame CIE identity and FDE start/extent census checker.

The checker reads artifacts/node/115/hl-node in place. The captured target is
never copied, executed, emulated or reached over a network. After the size and
SHA-256 authenticate, it re-derives the CIE records, the per-CIE FDE counts,
the terminator offset and the FDE start-address/extent census directly from
the pinned .eh_frame bytes and compares every derived value with the recorded
packet research/work-items/RE-001-node115-ehframe-cie-census/evidence.json.

Every identity fact -- the ELF header, the .eh_frame/.text section headers,
the CIE/FDE stream and the recorded packet -- is read through one validated
identity reader, so a malformed or mismatched spelling cannot silently attest
the census.

Usage:
  python3 tools/foundation_ehframe_cie_census.py            verify the packet
  python3 tools/foundation_ehframe_cie_census.py --derive   print derived values

Exit 0 means every recorded value matched the target bytes. A mismatch, a
missing packet or a corrupted input exits 1 with a reason on stderr.
'''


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

import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
EVIDENCE = (ROOT / 'research' / 'work-items'
            / 'RE-001-node115-ehframe-cie-census' / 'evidence.json')
TARGET_SIZE = 105896032
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EH_FRAME_VA = 0xca6ed8
EH_FRAME_SIZE = 7803772
TEXT_VA = 0x1419300
TEXT_SIZE = 83719936
MASK64 = (1 << 64) - 1
NUL = bytes([0])
ELF_MAGIC = bytes([0x7f, 0x45, 0x4c, 0x46])
ELF64_SECTION = 64
EM_X86_64 = 62
SHT_PROGBITS = 1
SHT_STRTAB = 3

# The exact section identity each census input must carry:
# name -> (type, allowed flags)
_SECTION_IDENTITY = {
    '.eh_frame': (SHT_PROGBITS, (0x2,)),
    '.text': (SHT_PROGBITS, (0x6,)),
}


class CheckError(Exception):
    pass


def _exact_bytes(data, what):
    if type(data) is not bytes:
        raise CheckError(what + ' is not exact bytes')
    return data


def _exact_int(value, what):
    if type(value) is not int:
        raise CheckError(what + ' is not an exact integer')
    return value


def _leb(buf, off, end, signed, what):
    result = 0
    shift = 0
    start = off
    while True:
        if off >= end:
            raise CheckError('truncated %s at 0x%x' % (what, start))
        byte = buf[off]
        off += 1
        if shift >= 64:
            raise CheckError('oversized %s at 0x%x' % (what, start))
        result |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            break
    value = result
    if signed and byte & 0x40:
        value = result - (1 << shift)
    if signed:
        if not -(1 << 63) <= value < (1 << 63):
            raise CheckError('%s overflows 64 bits at 0x%x' % (what, start))
    elif value > MASK64:
        raise CheckError('%s overflows 64 bits at 0x%x' % (what, start))
    # Canonical (minimal) spelling only: re-encoding must reproduce the bytes.
    encoded = bytearray()
    rest = value
    while True:
        piece = rest & 0x7f
        rest >>= 7
        if signed:
            done = (rest == 0 and not piece & 0x40) or \
                (rest == -1 and piece & 0x40)
        else:
            done = rest == 0
        encoded.append(piece if done else piece | 0x80)
        if done:
            break
    if bytes(encoded) != buf[start:off]:
        raise CheckError('non-canonical %s at 0x%x' % (what, start))
    return value, off


def uleb(buf, off, end=None):
    _exact_bytes(buf, 'LEB128 input')
    if end is None:
        end = len(buf)
    return _leb(buf, off, end, False, 'ULEB128')


def sleb(buf, off, end=None):
    _exact_bytes(buf, 'LEB128 input')
    if end is None:
        end = len(buf)
    return _leb(buf, off, end, True, 'SLEB128')


def read_encoded(buf, off, enc, field_va, end=None):
    '''Read one DW_EH_PE encoded pointer exactly as spelled.

    The format nibble selects the stored width (DW_EH_PE_uleb128 really is a
    ULEB128, absptr really is 8 bytes); the application nibble must be
    absolute or pc-relative; the indirect bit is reported by the caller where
    it matters and never folded away here.
    '''
    _exact_bytes(buf, 'encoded pointer input')
    _exact_int(enc, 'DW_EH_PE encoding')
    _exact_int(field_va, 'encoded pointer field address')
    if not 0 <= enc <= 0xff:
        raise CheckError('DW_EH_PE encoding 0x%x is not a byte' % enc)
    if end is None:
        end = len(buf)
    fmt = enc & 0x0f
    app = enc & 0x70
    if fmt == 0x01:
        val, off = _leb(buf, off, end, False, 'ULEB128')
    elif fmt == 0x09:
        val, off = _leb(buf, off, end, True, 'SLEB128')
    else:
        sizes = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8,
                 0x0a: 2, 0x0b: 4, 0x0c: 8}
        if fmt not in sizes:
            raise CheckError('unsupported DW_EH_PE format 0x%02x at 0x%x'
                             % (fmt, off))
        size = sizes[fmt]
        if off + size > end:
            raise CheckError('truncated encoded pointer at 0x%x' % off)
        code = {0x00: 'Q', 0x02: 'H', 0x03: 'I', 0x04: 'Q',
                0x0a: 'h', 0x0b: 'i', 0x0c: 'q'}[fmt]
        val = struct.unpack_from('<' + code, buf, off)[0]
        off += size
    if app == 0x10:
        val = (val + field_va) & MASK64
    elif app != 0x00:
        raise CheckError('unsupported DW_EH_PE application 0x%02x' % app)
    return val & MASK64, off


def elf_sections(data):
    _exact_bytes(data, 'target bytes')
    if len(data) < 64:
        raise CheckError('truncated ELF header')
    if data[:16] != ELF_MAGIC + bytes([2, 1, 1, 0, 0]) + bytes(7):
        raise CheckError('not an exact ELFCLASS64 little-endian System V '
                         'identity')
    e_type, e_machine, e_version = struct.unpack_from('<HHI', data, 16)
    if e_type not in (2, 3):
        raise CheckError('not an ET_EXEC/ET_DYN executable')
    if e_machine != EM_X86_64:
        raise CheckError('not EM_X86_64')
    if e_version != 1:
        raise CheckError('not EV_CURRENT')
    e_flags, = struct.unpack_from('<I', data, 48)
    if e_flags != 0:
        raise CheckError('unexpected e_flags 0x%x' % e_flags)
    ehsize, phentsize, _phnum, shentsize, shnum, shstrndx = \
        struct.unpack_from('<HHHHHH', data, 52)
    if ehsize != 64:
        raise CheckError('unexpected ELF header size %d' % ehsize)
    if phentsize not in (0, 56):
        raise CheckError('unexpected program header entry size %d' % phentsize)
    if shentsize != ELF64_SECTION:
        raise CheckError('unexpected section header size %d' % shentsize)
    shoff, = struct.unpack_from('<Q', data, 0x28)
    if shoff == 0 or shoff % 8 != 0:
        raise CheckError('unexpected section table offset 0x%x' % shoff)
    if shoff + ELF64_SECTION > len(data):
        raise CheckError('section table past end of file')

    def raw_entry(index):
        base = shoff + index * ELF64_SECTION
        if base + ELF64_SECTION > len(data):
            raise CheckError('section table past end of file')
        return struct.unpack_from('<IIQQQQIIQQ', data, base)

    first = raw_entry(0)
    if shnum == 0:
        # Extended numbering: the real count lives in section 0's sh_size.
        shnum = first[5]
    if shstrndx == 0xffff:
        shstrndx = first[6]
    if shnum <= 0:
        raise CheckError('no sections')
    if shoff + shnum * ELF64_SECTION > len(data):
        raise CheckError('section table past end of file')
    if not 0 < shstrndx < shnum:
        raise CheckError('section name table index out of range')
    headers = []
    for index in range(shnum):
        fields = raw_entry(index)
        headers.append({'index': index, 'name_offset': fields[0],
                        'type': fields[1], 'flags': fields[2],
                        'addr': fields[3], 'offset': fields[4],
                        'size': fields[5], 'link': fields[6],
                        'info': fields[7], 'addralign': fields[8],
                        'entsize': fields[9]})
    null = headers[0]
    if (null['name_offset'] or null['type'] or null['flags'] or null['addr']
            or null['offset'] or null['info'] or null['addralign']
            or null['entsize']):
        raise CheckError('section 0 is not the null section')
    strtab = headers[shstrndx]
    if (strtab['type'] != SHT_STRTAB or strtab['flags'] or strtab['addr']
            or strtab['link'] or strtab['info']
            or strtab['addralign'] != 1 or strtab['entsize']):
        raise CheckError('section name table has an unexpected identity')
    if strtab['size'] == 0 or \
            strtab['offset'] + strtab['size'] > len(data):
        raise CheckError('section name table past end of file')
    names = data[strtab['offset']:strtab['offset'] + strtab['size']]
    if names[:1] != NUL or names[-1:] != NUL:
        raise CheckError('section name table is not NUL-framed')
    sections = {}
    for header in headers:
        if header['name_offset'] >= len(names):
            raise CheckError('section name past name table')
        stop = names.find(NUL, header['name_offset'])
        if stop < 0:
            raise CheckError('unterminated section name')
        raw = names[header['name_offset']:stop]
        if not all(0x20 <= byte < 0x7f for byte in raw):
            raise CheckError('section name is not printable ASCII')
        header['name'] = raw.decode('ascii')
        if header['index'] > 0 and not header['name']:
            raise CheckError('unnamed section past section 0')
        if header['name']:
            if header['name'] in sections:
                raise CheckError('duplicate section name ' + header['name'])
            sections[header['name']] = header
    return sections


def _validate_section(data, section, name):
    _exact_bytes(data, 'target bytes')
    if type(section) is not dict or section.get('name') != name:
        raise CheckError('section is not ' + name)
    want_type, want_flags = _SECTION_IDENTITY[name]
    if section.get('type') != want_type:
        raise CheckError(name + ' has an unexpected section type')
    if section.get('flags') not in want_flags:
        raise CheckError(name + ' has unexpected section flags')
    if section.get('entsize') != 0:
        raise CheckError(name + ' carries a stray entry size')
    if section.get('link') != 0 or section.get('info') != 0:
        raise CheckError(name + ' carries a stray link/info')
    align = section.get('addralign')
    if type(align) is not int or align <= 0 or align & (align - 1):
        raise CheckError(name + ' alignment is not a power of two')
    for field in ('addr', 'offset', 'size'):
        _exact_int(section.get(field), name + ' ' + field)
    if section['size'] <= 0:
        raise CheckError(name + ' is empty')
    if section['addr'] == 0:
        raise CheckError(name + ' has a null address')
    if section['addr'] % align or section['offset'] % align:
        raise CheckError(name + ' address/offset violates its alignment')
    if (section['addr'] - section['offset']) % 4096 != 0:
        raise CheckError(name + ' address and offset are not page-congruent')
    if section['offset'] + section['size'] > len(data):
        raise CheckError(name + ' extent overruns the target file')
    return section


def _parse_cie(buf, body, end, eh_va):
    '''Parse one CIE body (after its CIE_id) bounded by its record end.'''
    cur = body
    if cur >= end:
        raise CheckError('truncated CIE at 0x%x' % body)
    version = buf[cur]
    cur += 1
    if version not in (1, 3, 4):
        raise CheckError('unsupported CIE version %d' % version)
    stop = buf.find(NUL, cur, end)
    if stop < 0:
        raise CheckError('unterminated CIE augmentation at 0x%x' % cur)
    raw_augmentation = buf[cur:stop]
    if not all(0x20 <= byte < 0x7f for byte in raw_augmentation):
        raise CheckError('CIE augmentation is not printable ASCII')
    augmentation = raw_augmentation.decode('ascii')
    cur = stop + 1
    if version == 4:
        if cur + 2 > end:
            raise CheckError('truncated CIE address/segment sizes')
        if buf[cur] != 8 or buf[cur + 1] != 0:
            raise CheckError('CIE is not the 64-bit flat address identity')
        cur += 2
    code_align, cur = _leb(buf, cur, end, False, 'ULEB128')
    if code_align == 0:
        raise CheckError('CIE code alignment factor is zero')
    data_align, cur = _leb(buf, cur, end, True, 'SLEB128')
    if data_align == 0:
        raise CheckError('CIE data alignment factor is zero')
    if version == 1:
        if cur >= end:
            raise CheckError('truncated CIE return register')
        ra_register = buf[cur]
        cur += 1
    else:
        ra_register, cur = _leb(buf, cur, end, False, 'ULEB128')
    if ra_register > 0xff:
        raise CheckError('CIE return register %d is out of range' % ra_register)
    fde_encoding = None
    lsda_encoding = None
    personality_encoding = None
    personality_va = None
    if augmentation:
        if augmentation[:1] != 'z':
            raise CheckError('unsupported CIE augmentation %r' % augmentation)
        letters = augmentation[1:]
        if len(set(letters)) != len(letters):
            raise CheckError('duplicate CIE augmentation letter')
        if not all(char in 'RPLSBG' for char in letters):
            raise CheckError('unsupported CIE augmentation %r' % augmentation)
        aug_len, cur = _leb(buf, cur, end, False, 'ULEB128')
        aug_end = cur + aug_len
        if aug_end > end:
            raise CheckError('CIE augmentation data past record end')
        cursor = cur
        for char in letters:
            if char == 'R':
                if cursor >= aug_end:
                    raise CheckError('truncated CIE FDE encoding')
                fde_encoding = buf[cursor]
                cursor += 1
                if fde_encoding & 0x80:
                    raise CheckError('indirect CIE FDE encoding is not '
                                     'attested')
                if (fde_encoding & 0x70) not in (0x00, 0x10):
                    raise CheckError('unsupported CIE FDE encoding '
                                     'application 0x%02x' % fde_encoding)
                if (fde_encoding & 0x0f) not in (0x00, 0x01, 0x02, 0x03,
                                                 0x04, 0x09, 0x0a, 0x0b,
                                                 0x0c):
                    raise CheckError('unsupported CIE FDE encoding format '
                                     '0x%02x' % fde_encoding)
            elif char == 'L':
                if cursor >= aug_end:
                    raise CheckError('truncated CIE LSDA encoding')
                lsda_encoding = buf[cursor]
                cursor += 1
                if (lsda_encoding & 0x70) not in (0x00, 0x10):
                    raise CheckError('unsupported CIE LSDA encoding '
                                     'application 0x%02x' % lsda_encoding)
            elif char == 'P':
                if cursor >= aug_end:
                    raise CheckError('truncated CIE personality encoding')
                personality_encoding = buf[cursor]
                cursor += 1
                personality_va, cursor = read_encoded(
                    buf, cursor, personality_encoding, eh_va + cursor, aug_end)
            # 'S', 'B' and 'G' carry no augmentation data.
        if cursor != aug_end:
            raise CheckError('CIE augmentation length does not match its '
                             'fields')
        cur = aug_end
    return {
        'version': version,
        'augmentation': augmentation,
        'code_align': code_align,
        'data_align': data_align,
        'ra_register': ra_register,
        'fde_encoding': ('0x%02x' % fde_encoding
                         if fde_encoding is not None else None),
        'lsda_encoding': ('0x%02x' % lsda_encoding
                          if lsda_encoding is not None else None),
        'personality_encoding': ('0x%02x' % personality_encoding
                                 if personality_encoding is not None else None),
        'personality_va': ('0x%x' % personality_va
                           if personality_va is not None else None),
        'fde_count': 0,
    }


def parse_eh_frame(buf, eh_va):
    _exact_bytes(buf, '.eh_frame bytes')
    _exact_int(eh_va, '.eh_frame address')
    if eh_va <= 0 or eh_va % 4 != 0:
        raise CheckError('.eh_frame address 0x%x is not a record boundary'
                         % eh_va)
    cies = []
    by_offset = {}
    fdes = []
    pos = 0
    terminator = None
    total = len(buf)
    while pos < total:
        if total - pos < 4:
            raise CheckError('trailing partial .eh_frame record at 0x%x' % pos)
        length = struct.unpack_from('<I', buf, pos)[0]
        if length == 0:
            terminator = pos
            if buf[pos + 4:] != bytes(total - pos - 4):
                raise CheckError('records follow the .eh_frame terminator')
            break
        if length == 0xffffffff:
            raise CheckError('64-bit .eh_frame record at 0x%x' % pos)
        body = pos + 4
        end = body + length
        if length < 4 or length % 4 != 0:
            raise CheckError('.eh_frame record at 0x%x does not tile the '
                             'section' % pos)
        if end > total:
            raise CheckError('record at 0x%x overruns .eh_frame' % pos)
        raw = buf[pos:end]
        ident = struct.unpack_from('<I', buf, body)[0]
        if ident == 0:
            entry = _parse_cie(buf, body + 4, end, eh_va)
            entry = dict({'section_offset': '0x%x' % pos}, **entry)
            entry['record_hex'] = raw.hex()
            entry['record_sha256'] = hashlib.sha256(raw).hexdigest()
            # Keep the recorded field order of the packet.
            entry = {key: entry[key] for key in (
                'section_offset', 'version', 'augmentation', 'code_align',
                'data_align', 'ra_register', 'fde_encoding', 'lsda_encoding',
                'personality_encoding', 'personality_va', 'record_hex',
                'record_sha256', 'fde_count')}
            cies.append(entry)
            by_offset[pos] = entry
        else:
            cie_offset = body - ident
            cie = by_offset.get(cie_offset)
            if cie is None:
                raise CheckError('FDE at 0x%x references unparsed CIE at 0x%x'
                                 % (pos, cie_offset))
            cursor = body + 4
            enc = strict_int(cie['fde_encoding'], 16) if cie['fde_encoding'] else 0
            start_va, cursor = read_encoded(buf, cursor, enc,
                                            eh_va + cursor, end)
            fmt = enc & 0x0f
            if fmt == 0:
                fmt = 0x03
            size, cursor = read_encoded(buf, cursor, fmt, 0, end)
            if start_va == 0:
                raise CheckError('FDE at 0x%x starts at the null address' % pos)
            if size == 0 or size > MASK64 - start_va:
                raise CheckError('FDE at 0x%x reports an empty or wrapping '
                                 'address range' % pos)
            if cie['augmentation'][:1] == 'z':
                aug_len, cursor = _leb(buf, cursor, end, False, 'ULEB128')
                if cursor + aug_len > end:
                    raise CheckError('FDE augmentation data past record end '
                                     'at 0x%x' % pos)
                cursor += aug_len
            cie['fde_count'] += 1
            fdes.append({'cie_offset': '0x%x' % cie_offset,
                         'start_va': start_va, 'size': size})
        pos = end
    return cies, fdes, terminator


def derive(data):
    _exact_bytes(data, 'target bytes')
    sections = elf_sections(data)
    if '.eh_frame' not in sections:
        raise CheckError('target has no .eh_frame section')
    if '.text' not in sections:
        raise CheckError('target has no .text section')
    eh = _validate_section(data, sections['.eh_frame'], '.eh_frame')
    text = _validate_section(data, sections['.text'], '.text')
    if eh['addr'] != EH_FRAME_VA:
        raise CheckError('.eh_frame VA 0x%x != pinned 0x%x' % (eh['addr'], EH_FRAME_VA))
    if eh['size'] != EH_FRAME_SIZE:
        raise CheckError('.eh_frame size %d != pinned %d' % (eh['size'], EH_FRAME_SIZE))
    if text['addr'] != TEXT_VA or text['size'] != TEXT_SIZE:
        raise CheckError('.text bounds differ from the pinned 0x%x/0x%x'
                         % (TEXT_VA, TEXT_SIZE))
    eh_bytes = data[eh['offset']:eh['offset'] + eh['size']]
    cies, fdes, terminator = parse_eh_frame(eh_bytes, eh['addr'])
    if not cies:
        raise CheckError('no CIE records derived from .eh_frame')
    if not fdes:
        raise CheckError('no FDE records derived from .eh_frame')
    counted = sum(cie['fde_count'] for cie in cies)
    if counted != len(fdes):
        raise CheckError('per-CIE FDE counts total %d, records %d'
                         % (counted, len(fdes)))

    starts = [fde['start_va'] for fde in fdes]
    counts = Counter(starts)
    distinct = sorted(counts)
    duplicates = sorted(va for va, count in counts.items() if count > 1)
    text_lo = text['addr']
    text_hi = text['addr'] + text['size']
    in_text = sum(1 for va in starts if text_lo <= va < text_hi)
    ordered = sorted((fde['start_va'], fde['size']) for fde in fdes)
    overlaps = 0
    covered = 0
    previous_end = -1
    for start, size in ordered:
        if start < previous_end:
            overlaps += 1
        covered += size
        if start + size > previous_end:
            previous_end = start + size

    identities = {}
    for cie in cies:
        key = (cie['version'], cie['augmentation'], cie['code_align'],
               cie['data_align'], cie['ra_register'], cie['fde_encoding'],
               cie['lsda_encoding'], cie['personality_encoding'],
               cie['personality_va'])
        slot = identities.setdefault(key, {
            'version': key[0], 'augmentation': key[1], 'code_align': key[2],
            'data_align': key[3], 'ra_register': key[4],
            'fde_encoding': key[5], 'lsda_encoding': key[6],
            'personality_encoding': key[7], 'personality_va': key[8],
            'cie_records': 0, 'fdes': 0})
        slot['cie_records'] += 1
        slot['fdes'] += cie['fde_count']

    return {
        'task': 'RE-001',
        'question': ('Which CIE records support the node #115 .eh_frame, and what '
                     'start-address and extent census do their FDEs give?'),
        'target_sha256': TARGET_SHA256,
        'target_size': TARGET_SIZE,
        'eh_frame': {
            'va': '0x%x' % eh['addr'],
            'file_offset': '0x%x' % eh['offset'],
            'size': eh['size'],
            'cie_records': len(cies),
            'fde_records': len(fdes),
            'terminator_offset': ('0x%x' % terminator
                                  if terminator is not None else None),
        },
        'text': {'va': '0x%x' % text['addr'], 'size': text['size']},
        'cies': cies,
        'cie_identities': [identities[key] for key in sorted(identities, key=str)],
        'fde_census': {
            'record_count': len(fdes),
            'distinct_start_va': len(distinct),
            'duplicate_start_count': len(duplicates),
            'duplicate_starts_sample': ['0x%x' % va for va in duplicates[:10]],
            'starts_in_text': in_text,
            'starts_outside_text': len(fdes) - in_text,
            'extent_bytes_total': covered,
            'overlapping_extent_count': overlaps,
            'lowest_start_va': '0x%x' % distinct[0],
            'highest_start_va': '0x%x' % distinct[-1],
            'distinct_start_sha256': hashlib.sha256(
                chr(10).join('%x' % va for va in distinct).encode('ascii')).hexdigest(),
        },
    }


def compare(derived, recorded, path):
    if isinstance(derived, dict):
        if type(recorded) is not dict:
            raise CheckError('recorded %s is not an object' % path)
        for key, value in derived.items():
            if key not in recorded:
                raise CheckError('recorded %s is missing field %r' % (path, key))
            compare(value, recorded[key], path + key + '.')
        for key in recorded:
            if key not in derived:
                raise CheckError('recorded %s carries unrecorded field %r'
                                 % (path, key))
    elif isinstance(derived, list):
        if type(recorded) is not list:
            raise CheckError('recorded %s is not a list' % path)
        if len(recorded) != len(derived):
            raise CheckError('recorded %s has %d entries, derived %d'
                             % (path, len(recorded), len(derived)))
        for index, value in enumerate(derived):
            compare(value, recorded[index], path + str(index) + '.')
    elif type(recorded) is not type(derived) or recorded != derived:
        # Exact identity: 1.0, True and '1' must not alias the integer 1.
        raise CheckError('recorded %s = %r, derived %r' % (path, recorded, derived))


def load_evidence(path):
    if not isinstance(path, Path):
        raise CheckError('evidence path is not an exact path')
    text = path.read_text(encoding='utf-8')

    def exact_object(pairs):
        record = {}
        for key, value in pairs:
            if key in record:
                raise CheckError('duplicate evidence key ' + key)
            record[key] = value
        return record

    def reject_constant(name):
        raise CheckError('evidence.json carries non-JSON constant ' + name)

    try:
        recorded = json.loads(text, object_pairs_hook=exact_object,
                              parse_constant=reject_constant)
    except ValueError as error:
        raise CheckError('evidence.json is not valid JSON: ' + str(error))
    if type(recorded) is not dict:
        raise CheckError('evidence.json must hold an object')
    return recorded


def negative_controls(report):
    def cie_digest(candidate):
        candidate['cies'][0]['record_sha256'] = '0' * 64

    def cie_count(candidate):
        candidate['cies'][1]['fde_count'] += 1

    def extent_total(candidate):
        candidate['fde_census']['extent_bytes_total'] += 1

    def terminator(candidate):
        candidate['eh_frame']['terminator_offset'] = '0x0'

    def lowest_start(candidate):
        candidate['fde_census']['lowest_start_va'] = '0x1400000'

    controls = [('cie record digest', cie_digest),
                ('per-cie fde count', cie_count),
                ('extent total', extent_total),
                ('terminator offset', terminator),
                ('lowest start va', lowest_start)]
    for name, mutate in controls:
        candidate = json.loads(json.dumps(report))
        mutate(candidate)
        try:
            compare(report, candidate, '')
        except CheckError:
            continue
        raise CheckError('corruption control %r was not rejected' % name)
    try:
        authenticate(TARGET_SIZE + 1, TARGET_SHA256)
    except CheckError:
        pass
    else:
        raise CheckError('corruption control for the target size was not rejected')
    try:
        authenticate(TARGET_SIZE, '0' * 64)
    except CheckError:
        pass
    else:
        raise CheckError('corruption control for the target digest was not rejected')


def authenticate(size, digest):
    _exact_int(size, 'target size')
    if type(digest) is not str or len(digest) != 64 or \
            any(char not in '0123456789abcdef' for char in digest):
        raise CheckError('target digest is not a canonical SHA-256 spelling')
    if size != TARGET_SIZE:
        raise CheckError('target size %d != pinned %d' % (size, TARGET_SIZE))
    if digest != TARGET_SHA256:
        raise CheckError('target digest %s != pinned %s' % (digest, TARGET_SHA256))


def main(argv):
    if type(argv) is not list or \
            argv not in ([], ['--derive']):
        raise CheckError('usage: foundation_ehframe_cie_census.py [--derive]')
    derive_only = argv == ['--derive']
    if not TARGET.is_file():
        raise CheckError('missing pinned target %s' % TARGET)
    data = TARGET.read_bytes()
    authenticate(len(data), hashlib.sha256(data).hexdigest())
    report = derive(data)
    if derive_only:
        print(json.dumps(report, indent=2))
        return 0
    if not EVIDENCE.is_file():
        raise CheckError('missing recorded packet %s' % EVIDENCE)
    recorded = load_evidence(EVIDENCE)
    compare(report, recorded, '')
    negative_controls(report)
    print('PACKET OK: %s matches the derived .eh_frame census'
          % EVIDENCE.parent.name)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except CheckError as error:
        sys.stderr.write('CHECK FAILED: ' + str(error) + chr(10))
        sys.exit(1)
