'''RE-001 node #115: one FDE-bound LSDA header and its call-site table.

Static read-only analysis of the pinned Linux x86-64 node #115 image. The
module authenticates artifacts/node/115/hl-node against its required SHA-256
and size, parses the ELF section table, walks .eh_frame CIEs and FDEs, selects
a concrete FDE whose CIE declares an LSDA pointer encoding, then decodes the
referenced .gcc_except_table LSDA header and the complete call-site table.

One validated identity reader covers the whole family: the ELF header and
section table, canonical LEB128 and DW_EH_PE encodings, CIE/FDE records and
their augmentation data, the LSDA header and call-site table, and the saved
packet (strict JSON, exact recorded identity, MANIFEST.sha256) are all read
through the exact grammars below, never first-matched, token-scraped or
type-aliased. The public checker API, CLI output and recorded facts are
preserved.

The target binary is never executed, copied or emulated.
'''

import hashlib
import json


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

import os
import re
import struct
import sys

TARGET = os.path.join('artifacts', 'node', '115', 'hl-node')
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105896032
NUL = bytes([0])
ELF_MAGIC = bytes([0x7F, 0x45, 0x4C, 0x46])
PE_OMIT = 0xFF
FORMAT_SIZE = {0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
SIGNED_FORMATS = (0x0A, 0x0B, 0x0C)
REQUIRED_SECTIONS = ('.text', '.eh_frame', '.gcc_except_table')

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
    '.gcc_except_table': (_SHT_PROGBITS, _SHF_ALLOC),
}
_RAW_CODES = {0x02: '<H', 0x0A: '<h', 0x03: '<I', 0x0B: '<i',
              0x00: '<Q', 0x04: '<Q', 0x0C: '<q'}
_AUGMENTATION = re.compile(r'^(?:|z[PLRS]+)$')
_MANIFEST_LINE = re.compile(r'^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$')
_PACKET_FILES = ('README.md', 'evidence.json')
_EVIDENCE_KEYS = {'task', 'component', 'claim_status', 'question', 'tool',
                  'target', 'derived'}


def _exact_int(value, what):
    if type(value) is not int:
        raise ValueError(what + ' is not an exact integer')
    return value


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


def _leb(blob, pos, signed, what):
    if type(blob) is not bytes:
        raise ValueError(what + ' input is not exact bytes')
    _exact_int(pos, what + ' offset')
    if not 0 <= pos < len(blob):
        raise ValueError('truncated %s at offset %d' % (what, pos))
    value = 0
    shift = 0
    cursor = pos
    while True:
        if cursor >= len(blob):
            raise ValueError('truncated %s at offset %d' % (what, pos))
        byte = blob[cursor]
        cursor += 1
        if cursor - pos > 10:
            raise ValueError(what + ' wider than 64 bits')
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    if signed and byte & 0x40:
        value -= 1 << shift
    if not -_MASK64 - 1 <= value <= _MASK64:
        raise ValueError(what + ' overflows 64 bits')
    canonical = _encode_sleb(value) if signed else _encode_uleb(value)
    if blob[pos:cursor] != canonical:
        raise ValueError('non-canonical ' + what)
    return value, cursor


def read_uleb(blob, pos):
    return _leb(blob, pos, False, 'uleb128')


def read_sleb(blob, pos):
    return _leb(blob, pos, True, 'sleb128')


def _check_encoding(encoding, what, allow_indirect, applications,
                    allow_omit=False):
    _exact_int(encoding, what + ' encoding')
    if not 0 <= encoding <= 0xFF:
        raise ValueError(what + ' encoding is not a byte')
    if encoding == PE_OMIT:
        if allow_omit:
            return encoding
        raise ValueError(what + ' encoding is DW_EH_PE_omit')
    if (encoding & 0x0F) not in FORMAT_SIZE and (encoding & 0x0F) not in (0x01, 0x09):
        raise ValueError('unsupported %s format 0x%02x' % (what, encoding & 0x0F))
    if (encoding & 0x70) not in applications:
        raise ValueError(
            'unsupported %s application 0x%02x' % (what, encoding & 0x70))
    if not allow_indirect and encoding & 0x80:
        raise ValueError(what + ' encoding is indirect')
    return encoding


def _read_raw(blob, pos, fmt):
    if fmt == 0x01:
        return read_uleb(blob, pos)
    if fmt == 0x09:
        return read_sleb(blob, pos)
    if fmt not in FORMAT_SIZE and fmt != 0x00:
        raise ValueError('unsupported pointer format 0x%02x' % fmt)
    width = 8 if fmt == 0x00 else FORMAT_SIZE[fmt]
    if type(blob) is not bytes or not 0 <= pos or pos + width > len(blob):
        raise ValueError('truncated encoded pointer at offset %d' % pos)
    return struct.unpack_from(_RAW_CODES[fmt], blob, pos)[0], pos + width


def read_encoded(blob, pos, encoding, field_va, datarel_va=0, func_va=0):
    '''Decode one DW_EH_PE pointer; returns (value, next_pos, indirect).

    Only absolute and pc-relative applications are part of this identity;
    datarel/funcrel/textrel spellings are rejected, never folded. The
    indirect flag is reported for the caller, which decides whether a
    stored (never dereferenced) pointer may carry it.
    '''
    _exact_int(field_va, 'encoded pointer field address')
    if encoding == PE_OMIT:
        return None, pos, False
    _check_encoding(encoding, 'DW_EH_PE', allow_indirect=True,
                    applications=(0x00, 0x10))
    raw, pos = _read_raw(blob, pos, encoding & 0x0F)
    value = field_va + raw if encoding & 0x70 == 0x10 else raw
    if not 0 <= value <= _MASK64:
        raise ValueError('encoded pointer outside the address space')
    return value, pos, bool(encoding & 0x80)


def _validate_section(data, section, name):
    want_type, want_flags = _SECTION_IDENTITY[name]
    if section.get('name') != name:
        raise ValueError('section is not ' + name)
    if section.get('type') != want_type:
        raise ValueError(name + ' has an unexpected section type')
    if section.get('flags') != want_flags:
        raise ValueError(name + ' has unexpected section flags')
    if section.get('entsize') != 0:
        raise ValueError(name + ' carries a stray entry size')
    if section.get('link') != 0 or section.get('info') != 0:
        raise ValueError(name + ' carries a stray link/info')
    align = section.get('addralign')
    if type(align) is not int or align <= 0 or align & (align - 1):
        raise ValueError(name + ' alignment is not a power of two')
    for field in ('va', 'offset', 'size'):
        _exact_int(section.get(field), name + ' ' + field)
    if section['size'] <= 0:
        raise ValueError(name + ' is empty')
    if section['va'] <= 0:
        raise ValueError(name + ' has a null address')
    if (section['va'] - section['offset']) % 4096 != 0:
        raise ValueError(name + ' address and offset are not page-congruent')
    if section['offset'] < 0 or section['offset'] + section['size'] > len(data):
        raise ValueError(name + ' extent overruns the target file')
    return section


def parse_sections(data):
    if type(data) is not bytes:
        raise ValueError('target bytes are not exact bytes')
    if len(data) < 64:
        raise ValueError('truncated ELF header')
    if data[:16] != b'\x7fELF\x02\x01\x01\x00\x00' + bytes(7):
        raise ValueError(
            'not an exact ELFCLASS64 little-endian System V identity')
    e_type, e_machine, e_version = struct.unpack_from('<HHI', data, 16)
    if e_type not in (2, 3):
        raise ValueError('not an ET_EXEC/ET_DYN executable')
    if e_machine != _EM_X86_64:
        raise ValueError('not EM_X86_64')
    if e_version != 1:
        raise ValueError('not EV_CURRENT')
    e_flags, = struct.unpack_from('<I', data, 48)
    if e_flags != 0:
        raise ValueError('unexpected e_flags')
    ehsize, phentsize, _phnum, shentsize, shnum, shstrndx = \
        struct.unpack_from('<HHHHHH', data, 52)
    if ehsize != 64:
        raise ValueError('unexpected ELF header size')
    if phentsize not in (0, 56):
        raise ValueError('unexpected program header entry size')
    if shentsize != 64:
        raise ValueError('unexpected section header size')
    shoff, = struct.unpack_from('<Q', data, 0x28)
    if shoff <= 0 or shoff % 8 != 0 or shoff + 64 > len(data):
        raise ValueError('unexpected section table offset')

    def raw_entry(index):
        base = shoff + index * 64
        if base + 64 > len(data):
            raise ValueError('section table past end of file')
        return struct.unpack_from('<IIQQQQIIQQ', data, base)

    first = raw_entry(0)
    if shnum == 0:
        shnum = first[5]
    if shstrndx == 0xFFFF:
        shstrndx = first[6]
    if shnum <= 0:
        raise ValueError('no sections')
    if shoff + shnum * 64 > len(data):
        raise ValueError('section table past end of file')
    if not 0 < shstrndx < shnum:
        raise ValueError('section name table index out of range')
    sections = []
    for index in range(shnum):
        fields = raw_entry(index)
        sections.append({'index': index, 'name_off': fields[0],
                         'type': fields[1], 'flags': fields[2],
                         'va': fields[3], 'offset': fields[4],
                         'size': fields[5], 'link': fields[6],
                         'info': fields[7], 'addralign': fields[8],
                         'entsize': fields[9]})
    null = sections[0]
    if (null['name_off'] or null['type'] or null['flags'] or null['va']
            or null['offset'] or null['info'] or null['addralign']
            or null['entsize']):
        raise ValueError('section 0 is not the null section')
    strings = sections[shstrndx]
    if (strings['type'] != _SHT_STRTAB or strings['flags'] or strings['va']
            or strings['link'] or strings['info']
            or strings['addralign'] != 1 or strings['entsize']):
        raise ValueError('section name table has an unexpected identity')
    if strings['size'] <= 0 or strings['offset'] + strings['size'] > len(data):
        raise ValueError('section name table past end of file')
    table = data[strings['offset']:strings['offset'] + strings['size']]
    if table[:1] != NUL or table[-1:] != NUL:
        raise ValueError('section name table is not NUL-framed')
    seen = set()
    for section in sections:
        if section['name_off'] >= len(table):
            raise ValueError('section name past name table')
        zero = table.find(NUL, section['name_off'])
        if zero < 0:
            raise ValueError('unterminated section name')
        raw_name = table[section['name_off']:zero]
        if not all(0x20 <= byte < 0x7F for byte in raw_name):
            raise ValueError('section name is not printable ASCII')
        name = raw_name.decode('ascii')
        if section['index'] > 0 and not name:
            raise ValueError('unnamed section past section 0')
        if name in seen:
            raise ValueError('duplicate section name ' + name)
        seen.add(name)
        section['name'] = name
    for section in sections:
        if section['name'] in _SECTION_IDENTITY:
            _validate_section(data, section, section['name'])
    return sections


def parse_cie(blob, pos, base_va, record_end=None):
    if type(blob) is not bytes:
        raise ValueError('CIE input is not exact bytes')
    _exact_int(pos, 'CIE offset')
    _exact_int(base_va, 'CIE base address')
    if record_end is None:
        record_end = len(blob)
    _exact_int(record_end, 'CIE record end')
    if not 0 <= pos < record_end <= len(blob):
        raise ValueError('CIE record outside its stream')
    start = pos
    version = blob[pos]
    pos += 1
    if version not in (1, 3, 4):
        raise ValueError('unsupported CIE version %d' % version)
    zero = blob.find(NUL, pos, record_end)
    if zero < 0:
        raise ValueError('unterminated CIE augmentation')
    raw_augmentation = blob[pos:zero]
    if not all(0x20 <= byte < 0x7F for byte in raw_augmentation):
        raise ValueError('CIE augmentation is not printable ASCII')
    augmentation = raw_augmentation.decode('ascii')
    if not _AUGMENTATION.match(augmentation):
        raise ValueError('unsupported CIE augmentation %r' % augmentation)
    if len(set(augmentation[1:])) != len(augmentation[1:]):
        raise ValueError('duplicate CIE augmentation %r' % augmentation)
    pos = zero + 1
    address_size = 8
    segment_size = 0
    if version == 4:
        if pos + 2 > record_end:
            raise ValueError('truncated CIE address/segment size')
        address_size = blob[pos]
        segment_size = blob[pos + 1]
        pos += 2
        if address_size != 8 or segment_size != 0:
            raise ValueError('unexpected CIE address/segment size')
    code_align, pos = read_uleb(blob, pos)
    if code_align <= 0:
        raise ValueError('CIE code alignment factor is zero')
    data_align, pos = read_sleb(blob, pos)
    if data_align == 0:
        raise ValueError('CIE data alignment factor is zero')
    if version == 1:
        if pos >= record_end:
            raise ValueError('truncated CIE return register')
        return_register = blob[pos]
        pos += 1
    else:
        return_register, pos = read_uleb(blob, pos)
    if pos > record_end:
        raise ValueError('CIE header overruns its record')
    cie = {'version': version, 'augmentation': augmentation,
           'address_size': address_size, 'segment_size': segment_size,
           'code_alignment': code_align, 'data_alignment': data_align,
           'return_address_register': return_register,
           'fde_encoding': 0x00, 'lsda_encoding': PE_OMIT,
           'personality': None, 'augmentation_data_length': None}
    if augmentation.startswith('z'):
        aug_len, pos = read_uleb(blob, pos)
        aug_end = pos + aug_len
        if aug_end > record_end:
            raise ValueError('CIE augmentation overruns its record')
        cie['augmentation_data_length'] = aug_len
        for char in augmentation[1:]:
            if char == 'R':
                if pos >= aug_end:
                    raise ValueError('truncated CIE FDE encoding')
                cie['fde_encoding'] = _check_encoding(
                    blob[pos], 'FDE', allow_indirect=False,
                    applications=(0x00, 0x10))
                pos += 1
            elif char == 'L':
                if pos >= aug_end:
                    raise ValueError('truncated CIE LSDA encoding')
                cie['lsda_encoding'] = _check_encoding(
                    blob[pos], 'LSDA', allow_indirect=True,
                    applications=(0x00, 0x10))
                pos += 1
            elif char == 'P':
                if pos >= aug_end:
                    raise ValueError('truncated CIE personality encoding')
                encoding = _check_encoding(
                    blob[pos], 'personality', allow_indirect=True,
                    applications=(0x00, 0x10))
                pos += 1
                value, pos, indirect = read_encoded(
                    blob, pos, encoding, base_va + pos)
                cie['personality'] = {'encoding': encoding, 'value': value,
                                      'indirect': indirect}
            elif char == 'S':
                continue
        if pos != aug_end:
            raise ValueError('CIE augmentation length mismatch')
    cie['size'] = pos - start
    return cie


def parse_fde(blob, pos, cie, base_va, record_end=None):
    if type(blob) is not bytes:
        raise ValueError('FDE input is not exact bytes')
    _exact_int(pos, 'FDE offset')
    _exact_int(base_va, 'FDE base address')
    if record_end is None:
        record_end = len(blob)
    if not 0 <= pos < record_end <= len(blob):
        raise ValueError('FDE record outside its stream')
    if type(cie) is not dict:
        raise ValueError('FDE CIE is not a record')
    encoding = _check_encoding(cie.get('fde_encoding'), 'FDE',
                               allow_indirect=False,
                               applications=(0x00, 0x10))
    entry, pos, entry_indirect = read_encoded(blob, pos, encoding,
                                              base_va + pos)
    if entry is None or entry <= 0:
        raise ValueError('FDE initial location is empty')
    length, pos = _read_raw(blob, pos, encoding & 0x0F)
    if length <= 0:
        raise ValueError('FDE extent is empty or negative')
    if entry + length > _MASK64 + 1:
        raise ValueError('FDE extent outside the address space')
    if pos > record_end:
        raise ValueError('FDE header overruns its record')
    fde = {'entry': entry, 'range': length, 'end': entry + length,
           'initial_location_encoding': encoding,
           'initial_location_indirect': entry_indirect,
           'range_indirect': False,
           'augmentation_data_length': None, 'lsda': None}
    augmentation = cie.get('augmentation')
    if type(augmentation) is not str or not _AUGMENTATION.match(augmentation):
        raise ValueError('FDE CIE augmentation is not an identity')
    if augmentation.startswith('z'):
        aug_len, pos = read_uleb(blob, pos)
        aug_end = pos + aug_len
        if aug_end > record_end:
            raise ValueError('FDE augmentation overruns its record')
        fde['augmentation_data_length'] = aug_len
        if 'L' in augmentation[1:]:
            lsda_encoding = _check_encoding(
                cie.get('lsda_encoding'), 'LSDA', allow_indirect=True,
                applications=(0x00, 0x10))
            lsda_pos = pos
            value, pos, indirect = read_encoded(
                blob, pos, lsda_encoding, base_va + pos)
            # A stored zero is the null pointer whatever the application:
            # the unwinder never adds the pc-relative base to it, so the
            # FDE carries no LSDA.
            stored, _end = _read_raw(blob, lsda_pos, lsda_encoding & 0x0F)
            if stored != 0:
                fde['lsda'] = {'encoding': lsda_encoding, 'value': value,
                               'indirect': indirect}
        if pos != aug_end:
            raise ValueError('FDE augmentation length mismatch')
    return fde, pos


def walk_eh_frame(blob, base_va):
    if type(blob) is bytearray:
        # Corruption controls pass a slice of a mutable image copy.
        blob = bytes(blob)
    if type(blob) is not bytes:
        raise ValueError('.eh_frame input is not exact bytes')
    _exact_int(base_va, '.eh_frame base address')
    cies = {}
    fdes = []
    pos = 0
    total = len(blob)
    while pos < total:
        if total - pos < 4:
            raise ValueError('trailing bytes in .eh_frame')
        if pos % 4 != 0:
            raise ValueError('.eh_frame record is not 4-byte aligned')
        start = pos
        length = struct.unpack_from('<I', blob, pos)[0]
        pos += 4
        if length == 0:
            if any(blob[pos:total]):
                raise ValueError(
                    'non-zero bytes after the .eh_frame terminator')
            break
        if length == 0xFFFFFFFF:
            raise ValueError('DWARF64 .eh_frame record is unsupported')
        if length < 4 or length % 4 != 0:
            raise ValueError(
                'unsupported .eh_frame record length %d' % length)
        record_end = pos + length
        if record_end > total:
            raise ValueError('record at offset %d overruns .eh_frame' % start)
        cie_pointer = struct.unpack_from('<I', blob, pos)[0]
        if cie_pointer == 0:
            cie = parse_cie(blob, pos + 4, base_va, record_end)
            cie['record_offset'] = start
            cie['record_bytes_hex'] = blob[start:record_end].hex()
            cies[start] = cie
        else:
            cie_offset = pos - cie_pointer
            if not 0 <= cie_offset < start or cie_offset not in cies:
                raise ValueError(
                    'FDE at %d references unknown CIE %d'
                    % (start, cie_offset))
            cie = cies[cie_offset]
            fde, _pos = parse_fde(blob, pos + 4, cie, base_va, record_end)
            fde['record_offset'] = start
            fde['cie_record_offset'] = cie_offset
            fde['record_bytes_hex'] = blob[start:record_end].hex()
            fdes.append(fde)
        pos = record_end
    return cies, fdes


def decode_lsda(blob, lsda_va, section_va):
    if type(blob) is not bytes:
        raise ValueError('LSDA input is not exact bytes')
    _exact_int(lsda_va, 'LSDA address')
    _exact_int(section_va, '.gcc_except_table address')
    pos = lsda_va - section_va
    if pos < 0 or pos >= len(blob):
        raise ValueError('LSDA pointer outside .gcc_except_table')
    header_start = pos
    lpstart_encoding = blob[pos]
    pos += 1
    lpstart_value = None
    if lpstart_encoding != PE_OMIT:
        _check_encoding(lpstart_encoding, 'LSDA LPStart',
                        allow_indirect=False, applications=(0x00, 0x10))
        lpstart_value, pos, _lp = read_encoded(
            blob, pos, lpstart_encoding, section_va + pos)
    if pos >= len(blob):
        raise ValueError('truncated LSDA header')
    ttype_encoding = blob[pos]
    pos += 1
    ttype_offset = None
    if ttype_encoding != PE_OMIT:
        # The type-table base may be datarel in the Itanium ABI; the
        # offset itself is a canonical ULEB128 and no value is folded.
        _check_encoding(ttype_encoding, 'LSDA TType',
                        allow_indirect=True,
                        applications=(0x00, 0x10, 0x30))
        ttype_offset, pos = read_uleb(blob, pos)
    if pos >= len(blob):
        raise ValueError('truncated LSDA header')
    call_site_encoding = blob[pos]
    pos += 1
    _check_encoding(call_site_encoding, 'LSDA call-site',
                    allow_indirect=False, applications=(0x00,))
    if (call_site_encoding & 0x0F) in SIGNED_FORMATS + (0x09,):
        raise ValueError('LSDA call-site encoding is signed')
    length_offset = pos - header_start
    table_length, pos = read_uleb(blob, pos)
    if table_length <= 0:
        raise ValueError('LSDA call-site table is empty')
    header_end = pos
    table_end = header_end + table_length
    if table_end > len(blob):
        raise ValueError('call-site table overruns .gcc_except_table')
    sites = []
    previous_end = None
    while pos < table_end:
        site_start, pos = _read_raw(blob, pos, call_site_encoding & 0x0F)
        site_length, pos = _read_raw(blob, pos, call_site_encoding & 0x0F)
        landing, pos = _read_raw(blob, pos, call_site_encoding & 0x0F)
        action, pos = read_uleb(blob, pos)
        if pos > table_end:
            raise ValueError('call-site table overruns its declared length')
        if site_start < 0 or site_length <= 0 or landing < 0:
            raise ValueError('call-site extent is empty or negative')
        if site_start + site_length > _MASK64 + 1:
            raise ValueError('call-site extent outside the address space')
        if previous_end is not None and site_start < previous_end:
            raise ValueError('call-site table overlaps or is out of order')
        previous_end = site_start + site_length
        sites.append({'index': len(sites),
                      'start_offset': site_start,
                      'byte_length': site_length,
                      'landing_pad': '0x%x' % landing,
                      'action': action})
    if pos != table_end or not sites:
        raise ValueError('call-site table does not consume its length')
    return {'header': {
                'lpstart_encoding': lpstart_encoding,
                'lpstart_value': None if lpstart_value is None else '0x%x' % lpstart_value,
                'ttype_encoding': ttype_encoding,
                'ttype_offset': ttype_offset,
                'call_site_encoding': call_site_encoding,
                'call_site_table_length': table_length,
                'call_site_table_length_offset': length_offset,
                'call_site_table_offset': header_end - header_start,
                'header_bytes_hex': blob[header_start:header_end].hex()},
            'call_site_table_bytes_hex': blob[header_end:table_end].hex(),
            'call_sites': sites}


def negative_controls(eh_blob, eh_va, gcc_blob, gcc_va, lsda_va, record):
    results = []

    def expect_reject(name, func):
        try:
            func()
        except ValueError:
            results.append({'control': name, 'outcome': 'rejected'})
        else:
            results.append({'control': name, 'outcome': 'ACCEPTED'})

    corrupted = bytearray(eh_blob)
    corrupted[0:4] = (0xFFFFFFF0).to_bytes(4, 'little')
    expect_reject('eh-frame-record-length-overflow',
                  lambda: walk_eh_frame(bytes(corrupted), eh_va))
    expect_reject('lsda-pointer-outside-section',
                  lambda: decode_lsda(gcc_blob, gcc_va + len(gcc_blob), gcc_va))
    offset = lsda_va - gcc_va
    header = record['header']
    table_end = offset + header['call_site_table_offset'] + header['call_site_table_length']
    expect_reject('call-site-table-truncated',
                  lambda: decode_lsda(gcc_blob[:table_end - 1], lsda_va, gcc_va))
    mutated = bytearray(gcc_blob)
    length_pos = offset + header['call_site_table_length_offset']
    mutated[length_pos] = (header['call_site_table_length'] - 1) & 0x7F
    try:
        altered = decode_lsda(bytes(mutated), lsda_va, gcc_va)
    except ValueError:
        results.append({'control': 'declared-table-length-shortened',
                        'outcome': 'rejected'})
    else:
        if altered['header']['call_site_table_length'] != header['call_site_table_length']:
            results.append({'control': 'declared-table-length-shortened',
                            'outcome': 'changed'})
        else:
            results.append({'control': 'declared-table-length-shortened',
                            'outcome': 'UNCHANGED'})
    for entry in results:
        if entry['outcome'] not in ('rejected', 'changed'):
            raise ValueError('negative control %s did not discriminate: %s'
                             % (entry['control'], entry['outcome']))
    return results


def analyse(path=TARGET):
    with open(path, 'rb') as handle:
        data = handle.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        raise ValueError('target digest %s is not the pinned %s'
                         % (digest, TARGET_SHA256))
    if len(data) != TARGET_SIZE:
        raise ValueError('target size %d is not the pinned %d'
                         % (len(data), TARGET_SIZE))
    sections = parse_sections(data)
    found = {}
    for section in sections:
        if section['name'] in REQUIRED_SECTIONS:
            found[section['name']] = section
    for name in REQUIRED_SECTIONS:
        if name not in found:
            raise ValueError('missing required section %s' % name)
    text = found['.text']
    eh = found['.eh_frame']
    gcc = found['.gcc_except_table']
    eh_blob = data[eh['offset']:eh['offset'] + eh['size']]
    gcc_blob = data[gcc['offset']:gcc['offset'] + gcc['size']]
    cies, fdes = walk_eh_frame(eh_blob, eh['va'])
    eligible = []
    for fde in fdes:
        if fde['lsda'] is None or fde['lsda']['value'] in (None, 0):
            continue
        if fde['lsda']['indirect'] or fde['entry'] in (None, 0):
            continue
        lsda_va = fde['lsda']['value']
        if not (gcc['va'] <= lsda_va < gcc['va'] + gcc['size']):
            continue
        try:
            record = decode_lsda(gcc_blob, lsda_va, gcc['va'])
        except ValueError:
            continue
        declared = record['header']['call_site_table_length']
        if not 12 <= declared <= 127:
            continue
        if len(record['call_sites']) < 2:
            continue
        eligible.append((fde['entry'], fde, record))
    if not eligible:
        raise ValueError('no FDE with a bounded LSDA call-site table found')
    eligible.sort(key=lambda item: item[0])
    _entry, fde, record = eligible[0]
    # The attested record is bound to its FDE, not merely decodable: the
    # extent lies in .text, LPStart is omitted or the FDE entry, the sites
    # form one contiguous chain ending exactly at the FDE range, and every
    # landing pad is 0 (none) or inside the FDE extent.
    if not (text['va'] <= fde['entry'] and fde['end'] <= text['va'] + text['size']):
        raise ValueError('selected FDE extent is not inside .text')
    lpstart = record['header']['lpstart_value']
    if lpstart is not None and int(lpstart, 16) != fde['entry']:
        raise ValueError('selected LSDA LPStart is not the FDE entry')
    previous_end = None
    for site in record['call_sites']:
        if previous_end is not None and site['start_offset'] != previous_end:
            raise ValueError('selected call-site table is not contiguous')
        previous_end = site['start_offset'] + site['byte_length']
        landing = int(site['landing_pad'], 16)
        if landing and landing >= fde['range']:
            raise ValueError('selected landing pad is outside the FDE extent')
    if previous_end != fde['range']:
        raise ValueError('selected call-site table does not end at the FDE range')
    cie = cies[fde['cie_record_offset']]
    lsda_va = fde['lsda']['value']
    controls = negative_controls(eh_blob, eh['va'], gcc_blob, gcc['va'],
                                 lsda_va, record)
    return {
        'target': {'path': TARGET, 'release': 115, 'sha256': digest,
                   'size': len(data)},
        'sections': {name: {'va': '0x%x' % found[name]['va'],
                            'file_offset': '0x%x' % found[name]['offset'],
                            'size': found[name]['size']}
                     for name in REQUIRED_SECTIONS},
        'eh_frame_census': {'cie_count': len(cies), 'fde_count': len(fdes),
                            'fdes_with_lsda': sum(1 for f in fdes if f['lsda']),
                            'eligible_call_site_fdes': len(eligible)},
        'cie': {'record_offset': '0x%x' % cie['record_offset'],
                'version': cie['version'],
                'augmentation': cie['augmentation'],
                'code_alignment': cie['code_alignment'],
                'data_alignment': cie['data_alignment'],
                'return_address_register': cie['return_address_register'],
                'fde_encoding': '0x%02x' % cie['fde_encoding'],
                'lsda_encoding': '0x%02x' % cie['lsda_encoding'],
                'personality': cie['personality'],
                'record_bytes_hex': cie['record_bytes_hex']},
        'fde': {'record_offset': '0x%x' % fde['record_offset'],
                'entry': '0x%x' % fde['entry'],
                'range': fde['range'], 'end': '0x%x' % fde['end'],
                'initial_location_encoding': '0x%02x' % fde['initial_location_encoding'],
                'augmentation_data_length': fde['augmentation_data_length'],
                'record_bytes_hex': fde['record_bytes_hex']},
        'lsda': {'va': '0x%x' % lsda_va,
                 'file_offset': '0x%x' % (gcc['offset'] + lsda_va - gcc['va']),
                 'encoding': '0x%02x' % fde['lsda']['encoding'],
                 'header': record['header'],
                 'call_site_table_bytes_hex': record['call_site_table_bytes_hex'],
                 'call_sites': record['call_sites']},
        'negative_controls': controls,
    }


def compare_recorded(recorded, derived, path=''):
    problems = []
    if type(recorded) is not type(derived):
        # 552.0 == 552 and True == 1 in Python; a recorded spelling that
        # only aliases the derived value is not the derived identity.
        problems.append('%s: recorded %r, derived %r'
                        % (path or '/', recorded, derived))
    elif isinstance(recorded, dict):
        for key in sorted(set(recorded) | set(derived)):
            sub = path + '/' + key
            if key not in derived:
                problems.append('%s: recorded but not derived' % sub)
                continue
            if key not in recorded:
                problems.append('%s: derived but not recorded' % sub)
                continue
            problems.extend(compare_recorded(recorded[key], derived[key], sub))
    elif isinstance(recorded, list):
        if len(recorded) != len(derived):
            problems.append('%s: recorded %d entries, derived %d'
                            % (path, len(recorded), len(derived)))
        else:
            for index, (left, right) in enumerate(zip(recorded, derived)):
                problems.extend(compare_recorded(left, right,
                                                 '%s[%d]' % (path, index)))
    elif recorded != derived:
        problems.append('%s: recorded %r, derived %r' % (path, recorded, derived))
    return problems


def _load_evidence(path):
    with open(path, 'rb') as handle:
        raw = handle.read()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('evidence.json is not UTF-8: %s' % error)

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError('evidence.json duplicate key %r' % key)
            out[key] = value
        return out

    def no_constants(value):
        raise ValueError('evidence.json non-JSON constant ' + value)

    try:
        evidence = _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=no_duplicates, parse_constant=no_constants, parse_float=_exact_json_read_float))
    except ValueError as error:
        raise ValueError('evidence.json is not strict JSON: %s' % error)
    if type(evidence) is not dict or set(evidence) != _EVIDENCE_KEYS:
        raise ValueError('evidence.json top-level keys mismatch')
    for key in ('task', 'component', 'claim_status', 'question', 'tool'):
        if type(evidence[key]) is not str or not evidence[key]:
            raise ValueError('evidence.json %s is not a recorded string' % key)
    if evidence['tool'] != 'tools/foundation_lsda_call_site.py':
        raise ValueError('evidence.json tool mismatch')
    target = evidence['target']
    if type(target) is not dict or set(target) != {'release', 'path',
                                                    'sha256', 'size'}:
        raise ValueError('evidence.json target keys mismatch')
    if (type(target['release']) is not int or target['release'] != 115
            or target['path'] != 'artifacts/node/115/hl-node'
            or target['sha256'] != TARGET_SHA256
            or type(target['size']) is not int
            or target['size'] != TARGET_SIZE):
        raise ValueError('evidence.json target identity mismatch')
    return evidence


def _verify_manifest(packet):
    manifest_path = os.path.join(packet, 'MANIFEST.sha256')
    if not os.path.isfile(manifest_path):
        return []
    with open(manifest_path, 'rb') as handle:
        raw = handle.read()
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as error:
        return ['MANIFEST.sha256 is not UTF-8: %s' % error]
    if not text.endswith('\n') or '\r' in text:
        return ['MANIFEST.sha256 is not LF-terminated lines']
    problems = []
    listed = []
    for line in text.splitlines():
        match = _MANIFEST_LINE.match(line)
        if match is None:
            problems.append('MANIFEST.sha256 line mismatch: %r' % line)
            continue
        digest, name = match.groups()
        listed.append(name)
        path = os.path.join(packet, name)
        if not os.path.isfile(path):
            problems.append('MANIFEST.sha256 lists missing file ' + name)
            continue
        with open(path, 'rb') as handle:
            actual = hashlib.sha256(handle.read()).hexdigest()
        if actual != digest:
            problems.append('MANIFEST.sha256 digest mismatch for ' + name)
    if sorted(listed) != sorted(_PACKET_FILES) or len(listed) != len(set(listed)):
        problems.append('MANIFEST.sha256 file set mismatch')
    return problems


def main(argv):
    path = TARGET
    packet = None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg in ('--target', '--packet'):
            if not args:
                raise SystemExit('missing value for %r' % arg)
            if arg == '--target':
                path = args.pop(0)
            else:
                packet = args.pop(0)
        else:
            raise SystemExit('unexpected argument %r' % arg)
    derived = analyse(path)
    if packet is None:
        print(json.dumps(derived, indent=2, sort_keys=True))
        return 0
    problems = _verify_manifest(packet)
    try:
        evidence = _load_evidence(os.path.join(packet, 'evidence.json'))
    except (OSError, ValueError) as error:
        problems.append(str(error))
        evidence = None
    if evidence is not None:
        recorded = evidence.get('derived')
        if recorded is None:
            problems.append('evidence.json has no derived block')
        else:
            problems.extend(compare_recorded(recorded, derived))
    if problems:
        print('packet mismatch: %d field(s)' % len(problems))
        for problem in problems:
            print('  ' + problem)
        return 1
    print('packet matches the derived node #115 LSDA record')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
