#!/usr/bin/env python3
"""RE-001 node #115 static-initializer census checker.

Re-derives the .init_array/.fini_array constructor census recorded in
research/work-items/RE-001-node115-init-array-census from the pinned node #115
target bytes. The target is read in place; it is never executed and never
copied. Exit status is nonzero when the packet is missing or incomplete, when
the target identity differs, or when a recorded value disagrees with the value
re-derived from those bytes.

Every identity fact -- the ELF header, the four section headers, the
R_X86_64_RELATIVE relocations, the array slots, the .eh_frame CIE/FDE stream
and the recorded packet -- is read through one validated identity reader, so a
malformed or mismatched spelling cannot silently attest the census.
"""

import hashlib
import json
import struct
from pathlib import Path

TARGET_SHA256 = (
    'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
)
TARGET_SIZE = 105896032
TARGET_PATH = Path('artifacts') / 'node' / '115' / 'hl-node'
PACKET_DIR = Path('research') / 'work-items' / 'RE-001-node115-init-array-census'
PACKET_FILES = ('README.md', 'evidence.json', 'init-array.txt', 'frames.txt')
R_X86_64_RELATIVE = 8
ELF64_SECTION = 64
ELF64_RELA = 24
EM_X86_64 = 62
SHT_PROGBITS = 1
SHT_RELA = 4
SHT_INIT_ARRAY = 14
SHT_FINI_ARRAY = 15
MASK64 = 0xffffffffffffffff

# The exact section identity each census input must carry:
# name -> (type, allowed flags, allowed entsizes, link rule)
# link rule: 'zero' (sh_link/sh_info both 0) or 'symtab' (sh_link names the
# symbol table, sh_info 0).
_SECTION_IDENTITY = {
    '.init_array': (SHT_INIT_ARRAY, (0x3, 0x200003), (0, 8), 'zero'),
    '.fini_array': (SHT_FINI_ARRAY, (0x3,), (0, 8), 'zero'),
    '.rela.dyn': (SHT_RELA, (0x2,), (ELF64_RELA,), 'symtab'),
    '.eh_frame': (SHT_PROGBITS, (0x2,), (0,), 'zero'),
}


def _exact_int(value, what):
    if not (type(value) is int):
        raise AssertionError(what + ' is not an exact integer')
    return value


def hx(value):
    _exact_int(value, 'hex value')
    if not (0 <= value <= MASK64):
        raise AssertionError('hex value out of u64 range')
    return '0x' + format(value, 'x')


def _exact_bytes(data):
    if not (type(data) is bytes):
        raise AssertionError('target bytes are not exact bytes')
    return data


def load_sections(data):
    _exact_bytes(data)
    if not (len(data) >= 64):
        raise AssertionError('truncated ELF header')
    if not (data[:16] == b'\x7fELF\x02\x01\x01\x00\x00' + b'\x00' * 7):
        raise AssertionError('not an exact ELFCLASS64 little-endian System V identity')
    e_type, e_machine, e_version = struct.unpack_from('<HHI', data, 16)
    if not (e_type in (2, 3)):
        raise AssertionError('not an ET_EXEC/ET_DYN executable')
    if not (e_machine == EM_X86_64):
        raise AssertionError('not EM_X86_64')
    if not (e_version == 1):
        raise AssertionError('not EV_CURRENT')
    e_flags, = struct.unpack_from('<I', data, 48)
    if not (e_flags == 0):
        raise AssertionError('unexpected e_flags')
    ehsize, phentsize, _phnum, shentsize, shnum, shstrndx = \
        struct.unpack_from('<HHHHHH', data, 52)
    if not (ehsize == 64):
        raise AssertionError('unexpected ELF header size')
    if not (phentsize in (0, 56)):
        raise AssertionError('unexpected program header entry size')
    if not (shentsize == ELF64_SECTION):
        raise AssertionError('unexpected section entry size')
    shoff, = struct.unpack_from('<Q', data, 0x28)
    if not (shoff > 0 and shoff % 8 == 0):
        raise AssertionError('unexpected section table offset')
    if not (shoff + ELF64_SECTION <= len(data)):
        raise AssertionError('section table past end of file')

    def raw_entry(index):
        offset = shoff + index * ELF64_SECTION
        if not (offset + ELF64_SECTION <= len(data)):
            raise AssertionError('section table past end of file')
        return struct.unpack_from('<IIQQQQIIQQ', data, offset)

    first = raw_entry(0)
    if shnum == 0:
        # Extended numbering: the real count lives in section 0's sh_size.
        shnum = first[5]
    if shstrndx == 0xffff:
        shstrndx = first[6]
    if not (shnum > 0):
        raise AssertionError('no sections')
    if not (shoff + shnum * ELF64_SECTION <= len(data)):
        raise AssertionError('section table past end of file')
    if not (0 < shstrndx < shnum):
        raise AssertionError('section name table index out of range')
    entries = []
    for index in range(shnum):
        fields = raw_entry(index)
        entries.append({
            'index': index,
            'name_off': fields[0],
            'type': fields[1],
            'flags': fields[2],
            'addr': fields[3],
            'offset': fields[4],
            'size': fields[5],
            'link': fields[6],
            'info': fields[7],
            'addralign': fields[8],
            'entsize': fields[9],
        })
    null = entries[0]
    if not (null['name_off'] == 0 and null['type'] == 0 and \
        null['flags'] == 0 and null['addr'] == 0 and null['offset'] == 0 and \
        null['info'] == 0 and null['addralign'] == 0 and \
        null['entsize'] == 0):
        raise AssertionError('section 0 is not the null section')
    table = entries[shstrndx]
    if not (table['type'] == 3 and table['flags'] == 0 and \
        table['addr'] == 0 and table['link'] == 0 and table['info'] == 0 and \
        table['addralign'] == 1 and table['entsize'] == 0):
        raise AssertionError('section name table has an unexpected identity')
    if not (table['size'] > 0 and \
        table['offset'] + table['size'] <= len(data)):
        raise AssertionError('section name table past end of file')
    names = data[table['offset']:table['offset'] + table['size']]
    if not (names[:1] == b'\x00' and names[-1:] == b'\x00'):
        raise AssertionError('section name table is not NUL-framed')
    for entry in entries:
        if not (entry['name_off'] < len(names)):
            raise AssertionError('section name past name table')
        stop = names.find(b'\x00', entry['name_off'])
        if not (stop >= 0):
            raise AssertionError('unterminated section name')
        raw = names[entry['name_off']:stop]
        if not (all(0x20 <= byte < 0x7f for byte in raw)):
            raise AssertionError('section name is not printable ASCII')
        entry['name'] = raw.decode('ascii')
        if entry['index'] > 0:
            if not (entry['name']):
                raise AssertionError('unnamed section past section 0')
    return entries


def section_table(entries):
    if not (type(entries) is list and entries):
        raise AssertionError('no section entries')
    table = {}
    for entry in entries:
        if not (type(entry) is dict and type(entry.get('name')) is str):
            raise AssertionError('malformed section entry')
        name = entry['name']
        if not name:
            if not (entry.get('index') == 0):
                raise AssertionError('unnamed section past section 0')
            continue
        if not (name not in table):
            raise AssertionError('duplicate section name ' + name)
        table[name] = entry
    return table


def _validate_section(data, section, name):
    _exact_bytes(data)
    if not (type(section) is dict):
        raise AssertionError(name + ' section is not a record')
    if not (section.get('name') == name):
        raise AssertionError('section is not ' + name)
    # ELF64 section-header widths (load_sections '<IIQQQQIIQQ'): sh_type,
    # sh_link and sh_info are u32; the rest are u64.  Exact ints only, so
    # bool/float/int-subclass spellings and negative or over-width
    # addr/offset/size cannot alias a native field.
    for field, limit in (('type', 0xffffffff), ('link', 0xffffffff),
                         ('info', 0xffffffff), ('flags', MASK64),
                         ('addr', MASK64), ('offset', MASK64),
                         ('size', MASK64), ('addralign', MASK64),
                         ('entsize', MASK64)):
        _exact_int(section.get(field), name + ' ' + field)
        if not (0 <= section[field] <= limit):
            raise AssertionError(name + ' ' + field + ' out of native width')
    want_type, want_flags, want_entsizes, link_rule = _SECTION_IDENTITY[name]
    if not (section.get('type') == want_type):
        raise AssertionError(name + ' has an unexpected section type')
    if not (section.get('flags') in want_flags):
        raise AssertionError(name + ' has unexpected section flags')
    if not (section.get('entsize') in want_entsizes):
        raise AssertionError(name + ' has an unexpected entry size')
    if link_rule == 'zero':
        if not (section.get('link') == 0 and section.get('info') == 0):
            raise AssertionError(name + ' carries a stray link/info')
    else:
        if not (type(section.get('link')) is int and section['link'] > 0 and \
            section.get('info') == 0):
            raise AssertionError(name + ' does not name its symbol table')
    if not (section.get('addralign') == 8):
        raise AssertionError(name + ' is not 8-byte aligned')
    for field in ('addr', 'offset', 'size'):
        _exact_int(section.get(field), name + ' ' + field)
    if not (section['size'] > 0):
        raise AssertionError(name + ' is empty')
    if not (section['addr'] % 8 == 0 and section['offset'] % 8 == 0):
        raise AssertionError(name + ' address/offset is not 8-byte aligned')
    if not ((section['addr'] - section['offset']) % 4096 == 0):
        raise AssertionError(name + ' address and offset are not page-congruent')
    if not (section['offset'] + section['size'] <= len(data)):
        raise AssertionError(name + ' past end of file')
    return section


def relative_relocations(data, section):
    _validate_section(data, section, '.rela.dyn')
    if not (section['size'] % ELF64_RELA == 0):
        raise AssertionError('.rela.dyn is not whole records')
    found = {}
    count = section['size'] // ELF64_RELA
    for index in range(count):
        offset = section['offset'] + index * ELF64_RELA
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, offset)
        if (r_info & 0xffffffff) != R_X86_64_RELATIVE:
            continue
        if not (r_info >> 32 == 0):
            raise AssertionError('RELATIVE relocation names a symbol')
        if not (r_offset != 0 and r_offset % 8 == 0):
            raise AssertionError('RELATIVE relocation target is not an aligned slot')
        if not (r_offset not in found):
            raise AssertionError('duplicate RELATIVE relocation for one slot')
        target = r_addend & MASK64
        if not (target != 0):
            raise AssertionError('RELATIVE relocation binds a null target')
        found[r_offset] = [target]
    return found, count


def slot_records(data, section, expected_type, relocations):
    name = {SHT_INIT_ARRAY: '.init_array',
            SHT_FINI_ARRAY: '.fini_array'}.get(expected_type)
    if not (name is not None):
        raise AssertionError('unexpected array section type')
    _validate_section(data, section, name)
    if not (type(relocations) is dict):
        raise AssertionError('relocations are not a record')
    if not (section['size'] % 8 == 0):
        raise AssertionError(name + ' size is not whole 8-byte slots')
    count = section['size'] // 8
    words = struct.unpack_from('<%dQ' % count, data, section['offset'])
    records = []
    for index in range(count):
        va = section['addr'] + index * 8
        targets = relocations.get(va, [])
        if not (type(targets) is list and len(targets) == 1):
            raise AssertionError('%s[%d] is not bound by exactly one RELATIVE relocation' % (
                name, index))
        if not (type(targets[0]) is int and 0 < targets[0] <= MASK64):
            raise AssertionError('%s[%d] RELATIVE target is not an exact address' % (name, index))
        if not (words[index] in (0, targets[0])):
            raise AssertionError('%s[%d] stored word disagrees with its RELATIVE target' % (
                name, index))
        records.append({'index': index, 'va': va, 'word': words[index],
                        'relative': list(targets)})
    return records


def slot_lines(section_name, records):
    if not (section_name in ('.init_array', '.fini_array')):
        raise AssertionError('unexpected array name')
    if not (type(records) is list and records):
        raise AssertionError('no slot records')
    lines = []
    for position, record in enumerate(records):
        if not (type(record) is dict and record.get('index') == position):
            raise AssertionError('slot records are not in index order')
        targets = record['relative']
        if not (type(targets) is list and len(targets) == 1):
            raise AssertionError('slot is not bound by exactly one RELATIVE relocation')
        lines.append('slot %s[%d] va=%s word=%s relative=%s' % (
            section_name, record['index'], hx(record['va']),
            hx(record['word']), hx(targets[0])))
    return lines


def digest_lines(lines):
    if not (type(lines) is list and lines):
        raise AssertionError('no lines to digest')
    for line in lines:
        if not (type(line) is str and line and '\n' not in line and \
            '\r' not in line):
            raise AssertionError('digest line is not one exact line')
    return hashlib.sha256(('\n'.join(lines) + '\n').encode('utf-8')).hexdigest()


def _leb(data, offset, end, signed):
    value = 0
    shift = 0
    start = offset
    while True:
        if not (offset < end):
            raise AssertionError('truncated LEB128')
        byte = data[offset]
        offset += 1
        if not (shift < 64 or (shift == 63 and byte in (0x00, 0x01, 0x7f))):
            raise AssertionError('LEB128 overflows 64 bits')
        value |= (byte & 0x7f) << shift
        shift += 7
        if not byte & 0x80:
            break
        if not (shift < 70):
            raise AssertionError('overlong LEB128')
    # Canonical (minimal) spelling only: re-encoding must reproduce the bytes.
    probe = value
    if signed and byte & 0x40:
        probe = value - (1 << shift)
    encoded = bytearray()
    rest = probe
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
    if not (bytes(encoded) == data[start:offset]):
        raise AssertionError('non-canonical LEB128')
    return probe, offset


def _read_encoded(data, offset, encoding, field_va, end):
    if not (type(encoding) is int and 0 <= encoding <= 0xff):
        raise AssertionError('DW_EH_PE encoding is not a byte')
    if not (not encoding & 0x80):
        raise AssertionError('indirect DW_EH_PE encoding is not attested')
    fmt = encoding & 0x0f
    if fmt in (0x01, 0x09):
        value, offset = _leb(data, offset, end, fmt == 0x09)
    else:
        sizes = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0a: 2, 0x0b: 4, 0x0c: 8}
        if not (fmt in sizes):
            raise AssertionError('unsupported DW_EH_PE format 0x%x' % fmt)
        size = sizes[fmt]
        if not (offset + size <= end):
            raise AssertionError('truncated encoded pointer')
        if fmt in (0x0a, 0x0b, 0x0c):
            code = ('h', 'i', 'q')[size // 4]
        else:
            code = ('H', 'I', 'Q')[size // 4]
        value = struct.unpack_from('<' + code, data, offset)[0]
        offset += size
    application = encoding & 0x70
    if application == 0x10:
        value += field_va
    elif application:
        raise AssertionError('unsupported DW_EH_PE application 0x%x' % application)
    return value & MASK64, offset


def _parse_cie(data, offset, end, va):
    if not (offset < end):
        raise AssertionError('truncated CIE')
    version = data[offset]
    if not (version in (1, 3, 4)):
        raise AssertionError('unsupported CIE version %d' % version)
    stop = data.find(b'\x00', offset + 1, end)
    if not (stop >= 0):
        raise AssertionError('unterminated CIE augmentation string')
    raw_augmentation = data[offset + 1:stop]
    if not (all(0x20 <= byte < 0x7f for byte in raw_augmentation)):
        raise AssertionError('CIE augmentation is not printable ASCII')
    augmentation = raw_augmentation.decode('ascii')
    offset = stop + 1
    if version == 4:
        if not (offset + 2 <= end):
            raise AssertionError('truncated CIE address/segment sizes')
        if not (data[offset] == 8 and data[offset + 1] == 0):
            raise AssertionError('CIE is not the 64-bit flat address identity')
        offset += 2
    code_alignment, offset = _leb(data, offset, end, False)
    if not (code_alignment > 0):
        raise AssertionError('CIE code alignment factor is zero')
    _data_alignment, offset = _leb(data, offset, end, True)
    if version == 1:
        if not (offset < end):
            raise AssertionError('truncated CIE return register')
        offset += 1
    else:
        _return_register, offset = _leb(data, offset, end, False)
    encoding = 0x00
    has_augmentation_data = False
    if augmentation:
        if not (augmentation.startswith('z')):
            raise AssertionError('unsupported CIE augmentation %r' % augmentation)
        letters = augmentation[1:]
        if not (len(set(letters)) == len(letters)):
            raise AssertionError('duplicate CIE augmentation letter')
        if not (all(char in 'RPLSBG' for char in letters)):
            raise AssertionError('unsupported CIE augmentation %r' % augmentation)
        length, offset = _leb(data, offset, end, False)
        aug_end = offset + length
        if not (aug_end <= end):
            raise AssertionError('CIE augmentation data past record end')
        position = offset
        for char in letters:
            if char == 'R':
                if not (position < aug_end):
                    raise AssertionError('truncated CIE FDE encoding')
                encoding = data[position]
                if not (not encoding & 0x80):
                    raise AssertionError('indirect CIE FDE encoding is not attested')
                position += 1
            elif char == 'P':
                if not (position < aug_end):
                    raise AssertionError('truncated CIE personality encoding')
                pointer_encoding = data[position]
                # Node 115 uses 0x9b in both zPLR personality fields.
                # Consume the signed displacement without following the slot.
                if pointer_encoding == 0x9b:
                    pointer_encoding = 0x1b
                position += 1
                _, position = _read_encoded(
                    data, position, pointer_encoding, 0, aug_end)
            elif char == 'L':
                if not (position < aug_end):
                    raise AssertionError('truncated CIE LSDA encoding')
                if not (not data[position] & 0x80):
                    raise AssertionError('indirect CIE LSDA encoding is not attested')
                position += 1
            # 'S', 'B' and 'G' carry no augmentation data.
        if not (position == aug_end):
            raise AssertionError('CIE augmentation length does not match its fields')
        offset = aug_end
        has_augmentation_data = True
    return {'va': va, 'encoding': encoding,
            'augmentation_data': has_augmentation_data}


def parse_eh_frame(data, section):
    _validate_section(data, section, '.eh_frame')
    base = section['offset']
    stop = base + section['size']
    offset = base
    cies = {}
    frames = []
    terminated = False
    while offset < stop:
        if not (stop - offset >= 4):
            raise AssertionError('trailing partial .eh_frame record')
        va = section['addr'] + (offset - base)
        length = struct.unpack_from('<I', data, offset)[0]
        offset += 4
        if length == 0:
            terminated = True
            if not (data[offset:stop] == b'\x00' * (stop - offset)):
                raise AssertionError('records follow the .eh_frame terminator')
            break
        if length == 0xffffffff:
            if not (offset + 8 <= stop):
                raise AssertionError('truncated extended .eh_frame length')
            length = struct.unpack_from('<Q', data, offset)[0]
            offset += 8
            if not (length >= 0xfffffff0):
                raise AssertionError('extended .eh_frame length spells a short record')
        body = offset
        record_end = body + length
        if not (length >= 4 and length % 4 == 0 and record_end <= stop):
            raise AssertionError('.eh_frame record does not tile the section')
        (first,) = struct.unpack_from('<I', data, body)
        if first == 0:
            if not (va not in cies):
                raise AssertionError('duplicate CIE record')
            cies[va] = _parse_cie(data, body + 4, record_end, va)
        else:
            cie_va = section['addr'] + (body - base) - first
            cie = cies.get(cie_va)
            if not (cie is not None):
                raise AssertionError('FDE references an unknown CIE')
            field_va = section['addr'] + (body + 4 - base)
            start, position = _read_encoded(
                data, body + 4, cie['encoding'], field_va, record_end)
            size, position = _read_encoded(
                data, position, cie['encoding'] & 0x0f, 0, record_end)
            if not (start != 0):
                raise AssertionError('FDE starts at the null address')
            if not (size > 0 and start + size <= MASK64):
                raise AssertionError('FDE reports an empty or wrapping address range')
            if cie['augmentation_data']:
                aug_length, position = _leb(data, position, record_end, False)
                if not (position + aug_length <= record_end):
                    raise AssertionError('FDE augmentation data past record end')
                position += aug_length
            frames.append({'start': start, 'end': start + size, 'cie': cie_va})
        offset = record_end
    if not (terminated or offset == stop):
        raise AssertionError('.eh_frame does not tile exactly')
    if not (cies and frames):
        raise AssertionError('.eh_frame holds no CIE/FDE stream')
    frames.sort(key=lambda frame: (frame['start'], frame['end']))
    for index in range(1, len(frames)):
        if not (frames[index - 1]['start'] != frames[index]['start']):
            raise AssertionError('duplicate FDE start address')
    return cies, frames


def fde_for(va, frames):
    _exact_int(va, 'slot address')
    if not (0 <= va <= MASK64):
        raise AssertionError('slot address out of u64 range')
    if not (type(frames) is list):
        raise AssertionError('frames are not a record')
    low = 0
    high = len(frames)
    while low < high:
        middle = (low + high) // 2
        if frames[middle]['start'] <= va:
            low = middle + 1
        else:
            high = middle
    index = low - 1
    steps = 0
    while index >= 0 and steps < 32:
        frame = frames[index]
        if frame['start'] <= va < frame['end']:
            return frame
        index -= 1
        steps += 1
    return None


def frame_lines(section_name, records, frames):
    if not (section_name in ('.init_array', '.fini_array')):
        raise AssertionError('unexpected array name')
    if not (type(records) is list and records):
        raise AssertionError('no slot records')
    lines = []
    covered = 0
    for position, record in enumerate(records):
        if not (type(record) is dict and record.get('index') == position):
            raise AssertionError('slot records are not in index order')
        frame = fde_for(record['va'], frames)
        if frame is None:
            lines.append('frame %s[%d] va=%s fde=none' % (
                section_name, record['index'], hx(record['va'])))
            continue
        covered += 1
        lines.append('frame %s[%d] va=%s fde=%s..%s bytes=%d' % (
            section_name, record['index'], hx(record['va']),
            hx(frame['start']), hx(frame['end']), frame['end'] - frame['start']))
    return lines, covered


def _array_summary(section, records, slot_text, frame_text, covered):
    return {
        'va': hx(section['addr']),
        'offset': hx(section['offset']),
        'size': section['size'],
        'count': len(records),
        'covered_by_relative': sum(1 for record in records if record['relative']),
        'slots_sha256': digest_lines(slot_text),
        'frames_sha256': digest_lines(frame_text),
        'fde_covered': covered,
        'fde_missing': len(records) - covered,
    }


def derive(root):
    if not (isinstance(root, Path)):
        raise AssertionError('root is not an exact path')
    binary = root / TARGET_PATH
    if not (binary.is_file() and not binary.is_symlink()):
        raise AssertionError('missing pinned target ' + str(binary))
    data = binary.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if not (digest == TARGET_SHA256):
        raise AssertionError('target digest mismatch: ' + digest)
    if not (len(data) == TARGET_SIZE):
        raise AssertionError('target size mismatch: %d' % len(data))
    sections = section_table(load_sections(data))
    names = ('.init_array', '.fini_array', '.rela.dyn', '.eh_frame')
    for name in names:
        if not (name in sections):
            raise AssertionError('required section missing: ' + name)
        _validate_section(data, sections[name], name)
    relocations, rela_records = relative_relocations(data, sections['.rela.dyn'])
    init = slot_records(data, sections['.init_array'], SHT_INIT_ARRAY, relocations)
    fini = slot_records(data, sections['.fini_array'], SHT_FINI_ARRAY, relocations)
    cies, frames = parse_eh_frame(data, sections['.eh_frame'])
    lines = {
        'init_lines': slot_lines('.init_array', init),
        'fini_lines': slot_lines('.fini_array', fini),
    }
    lines['init_frames'], init_covered = frame_lines('.init_array', init, frames)
    lines['fini_frames'], fini_covered = frame_lines('.fini_array', fini, frames)
    derived = {
        'target_path': TARGET_PATH.as_posix(),
        'target_sha256': digest,
        'target_size': len(data),
        'sections': {},
        'rela_dyn': {'records': rela_records, 'relative_targets': len(relocations)},
        'eh_frame': {'cie_records': len(cies), 'fde_records': len(frames)},
        'init_array': _array_summary(sections['.init_array'], init,
                                     lines['init_lines'], lines['init_frames'], init_covered),
        'fini_array': _array_summary(sections['.fini_array'], fini,
                                     lines['fini_lines'], lines['fini_frames'], fini_covered),
    }
    for name in names:
        entry = sections[name]
        derived['sections'][name] = {
            'index': entry['index'],
            'type': entry['type'],
            'flags': hx(entry['flags']),
            'addr': hx(entry['addr']),
            'offset': hx(entry['offset']),
            'size': entry['size'],
            'entsize': entry['entsize'],
        }
    return derived, lines


def compare(path, recorded, derived, mismatches):
    if isinstance(derived, dict):
        if type(recorded) is not dict:
            mismatches.append((path, recorded, derived))
            return
        for key in sorted(derived):
            compare(path + '.' + key, recorded.get(key, '<missing>'),
                    derived[key], mismatches)
        for key in sorted(recorded, key=repr):
            if key not in derived:
                mismatches.append((path + '.' + key, recorded[key], '<unrecorded>'))
        return
    # Exact identity: 1.0 and True must not alias the derived integer 1.
    if type(recorded) is not type(derived) or recorded != derived:
        mismatches.append((path, recorded, derived))


def comparator_controls():
    probe = []
    compare('control', {'value': 1}, {'value': 2}, probe)
    if not (len(probe) == 1):
        raise AssertionError('comparator did not report a changed scalar')
    probe = []
    compare('control', {'value': 1}, {'value': 1}, probe)
    if not (not probe):
        raise AssertionError('comparator reported an identical scalar')
    probe = []
    compare('control', {}, {'value': 1}, probe)
    if not (len(probe) == 1):
        raise AssertionError('comparator did not report a missing record')
    probe = []
    compare('control', {'value': 1, 'bogus': 2}, {'value': 1}, probe)
    if not (len(probe) == 1):
        raise AssertionError('comparator did not report an unrecorded field')
    for alias in (1.0, True):
        probe = []
        compare('control', {'value': alias}, {'value': 1}, probe)
        if not (len(probe) == 1):
            raise AssertionError('comparator aliased a non-integer spelling')


def digest_controls(lines):
    for key in sorted(lines):
        body = lines[key]
        mutated = list(body)
        mutated[0] = mutated[0] + 'x'
        if not (digest_lines(mutated) != digest_lines(body)):
            raise AssertionError('record digest does not bind ' + key)


def _line_slot(line):
    if not (type(line) is str):
        raise AssertionError('excerpt line is not exact text')
    head = line.partition('] ')[0]
    section, _, index = head.rpartition('[')
    if not (section in ('slot .init_array', 'slot .fini_array',
                       'frame .init_array', 'frame .fini_array')):
        raise AssertionError('excerpt line names no array slot: ' + line)
    if not (index.isdigit() and str(int(index)) == index):
        raise AssertionError('excerpt line index is not canonical: ' + line)
    return section, int(index)


def check_excerpts(packet, lines, recorded, mismatches):
    if not (isinstance(packet, Path)):
        raise AssertionError('packet is not an exact path')
    if not (type(recorded) is dict):
        raise AssertionError('recorded evidence is not an object')
    allowed = {
        'init-array.txt': set(lines['init_lines']),
        'frames.txt': set(lines['init_frames'] + lines['fini_frames']),
    }
    entry = recorded.get('excerpts')
    if type(entry) is dict:
        for key in sorted(entry, key=repr):
            if key not in ('init-array.txt', 'frames.txt'):
                mismatches.append(('excerpts.' + key, entry[key], '<unrecorded>'))
    for name in ('init-array.txt', 'frames.txt'):
        text = (packet / name).read_text(encoding='utf-8')
        if not (text.endswith('\n') and '\r' not in text):
            raise AssertionError(name + ' is not exact LF-terminated text')
        body = text[:-1].split('\n')
        if not (body and all(body)):
            raise AssertionError(name + ' records no observed line')
        if not (all(line == line.strip() for line in body)):
            raise AssertionError(name + ' line carries stray whitespace')
        if not (len(body) <= 64):
            raise AssertionError(name + ' is longer than the bounded excerpt')
        last = {}
        for line in body:
            if not (line in allowed[name]):
                raise AssertionError(name + ' line is not derived from the target: ' + line)
            section, index = _line_slot(line)
            if not (last.get(section, -1) < index):
                raise AssertionError(name + ' lines are not in increasing order: ' + line)
            last[section] = index
        if not (type(entry) is dict and name in entry):
            raise AssertionError('evidence.json lacks excerpts.' + name)
        if type(entry[name]) is not int or entry[name] != len(body):
            mismatches.append(('excerpts.' + name, entry[name], len(body)))


def check_observed(recorded, lines, mismatches):
    if not (type(recorded) is dict):
        raise AssertionError('recorded evidence is not an object')
    allowed = {
        'observed_slot_lines': set(lines['init_lines'] + lines['fini_lines']),
        'observed_frame_lines': set(lines['init_frames'] + lines['fini_frames']),
    }
    for name in ('observed_slot_lines', 'observed_frame_lines'):
        body = recorded.get(name)
        if type(body) is not list or not body:
            mismatches.append((name, body, '<non-empty list of derived lines>'))
            continue
        last = {}
        for line in body:
            if type(line) is not str or line not in allowed[name]:
                mismatches.append((name, line, '<line derived from the target>'))
                continue
            section, index = _line_slot(line)
            if last.get(section, -1) >= index:
                mismatches.append((name, line, '<lines in increasing slot order>'))
            last[section] = index


def load_evidence(path):
    if not (isinstance(path, Path)):
        raise AssertionError('evidence path is not an exact path')
    text = path.read_text(encoding='utf-8')

    def exact_object(pairs):
        record = {}
        for key, value in pairs:
            if not (key not in record):
                raise AssertionError('duplicate evidence key ' + key)
            record[key] = value
        return record

    def reject_constant(name):
        raise AssertionError('evidence.json carries non-JSON constant ' + name)

    try:
        recorded = json.loads(text, object_pairs_hook=exact_object,
                              parse_constant=reject_constant)
    except ValueError as error:
        raise AssertionError('evidence.json is not valid JSON: ' + str(error))
    if not (type(recorded) is dict):
        raise AssertionError('evidence.json must hold an object')
    return recorded


def main():
    root = Path(__file__).resolve().parents[1]
    derived, lines = derive(root)
    print('target path ' + str(TARGET_PATH))
    print('target sha256 ' + derived['target_sha256'])
    print('target size %d' % derived['target_size'])
    for name in ('.init_array', '.fini_array', '.rela.dyn', '.eh_frame'):
        entry = derived['sections'][name]
        print('section %s index=%d type=%d flags=%s addr=%s offset=%s size=%d entsize=%d' % (
            name, entry['index'], entry['type'], entry['flags'], entry['addr'],
            entry['offset'], entry['size'], entry['entsize']))
    print('rela.dyn records %d relative targets %d' % (
        derived['rela_dyn']['records'], derived['rela_dyn']['relative_targets']))
    print('.eh_frame cie_records %d fde_records %d' % (
        derived['eh_frame']['cie_records'], derived['eh_frame']['fde_records']))
    for name in ('init_array', 'fini_array'):
        entry = derived[name]
        print('%s count=%d size=%d covered_by_relative=%d fde_covered=%d fde_missing=%d' % (
            name, entry['count'], entry['size'], entry['covered_by_relative'],
            entry['fde_covered'], entry['fde_missing']))
        print(name + ' slots_sha256 ' + entry['slots_sha256'])
        print(name + ' frames_sha256 ' + entry['frames_sha256'])
    for line in lines['init_lines'][:8]:
        print(line)
    for line in lines['init_lines'][-4:]:
        print(line)
    for line in lines['init_frames'][:6]:
        print(line)
    for line in lines['fini_lines']:
        print(line)
    for line in lines['fini_frames']:
        print(line)
    packet = root / PACKET_DIR
    for name in PACKET_FILES:
        print('packet file ' + name + ' present=' + str((packet / name).is_file()))
    missing = [name for name in PACKET_FILES if not (packet / name).is_file()]
    if not (not missing):
        raise AssertionError('evidence packet is incomplete, missing: ' + ', '.join(missing))
    recorded = load_evidence(packet / 'evidence.json')
    mismatches = []
    core = {key: value for key, value in recorded.items()
            if key not in ('excerpts', 'observed_slot_lines', 'observed_frame_lines')}
    compare('evidence', core, derived, mismatches)
    check_excerpts(packet, lines, recorded, mismatches)
    check_observed(recorded, lines, mismatches)
    comparator_controls()
    digest_controls(lines)
    for path, was, now in mismatches:
        print('MISMATCH %s recorded=%r derived=%r' % (path, was, now))
    if not (not mismatches):
        raise AssertionError('%d recorded value(s) disagree with the target bytes' % len(mismatches))
    print('packet verified')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
