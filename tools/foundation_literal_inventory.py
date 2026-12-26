#!/usr/bin/env python3
'''Re-derive the node #115 RE-015 hl-node literal inventory from pinned bytes.

The pinned target artifacts/node/115/hl-node is read in place. It is never
executed, copied or modified. Every value saved under
research/work-items/RE-015-node115-literal-inventory is derived again from
those bytes and compared field by field. Corruption controls alter a derived
record in memory and assert that the comparator rejects it.
'''
import argparse
import copy
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET = ROOT / TARGET_REL
PACKET = ROOT / 'research/work-items/RE-015-node115-literal-inventory'
EVIDENCE = PACKET / 'evidence.json'
EXPECTED_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LITERAL = b'hl-node'
SCAN_SECTIONS = ('.rodata', '.data.rel.ro', '.data')
PRINTED_HITS = 3
R_X86_64_RELATIVE = 8

# One validated identity reader for every fact this module attests.
# Sections, the literal scan, the .rela.dyn counts and the saved
# evidence were each read ad hoc: a duplicate .rodata decoy shadowed
# the real section (first name won), a non-allocated or NOBITS section
# answered the scan from file bytes it does not carry, .rela.dyn was
# optional and its records were counted through a trailing partial
# record, symbol-carrying/negative RELATIVE records and duplicate or
# unaligned slots, a valid extended-numbering section table was
# refused while an out-of-range shstrndx fell back to header zero, any
# machine/type ELF attested, bool/float spellings aliased in reads and
# in the evidence comparator, and duplicate JSON keys or NaN in the
# evidence silently folded. Everything below goes through the exact
# readers here, so a fact is only attested under the identity it claims.
_SHT_NULL = 0
_SHT_PROGBITS = 1
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_NOBITS = 8
_SHT_DYNSYM = 11
_SHF_ALLOC = 2
_SHN_XINDEX = 0xffff
_U64 = (1 << 64) - 1


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def require(condition, message):
    if type(condition) is not bool:
        raise ValueError('require condition must be exact bool')
    if type(message) is not str:
        raise ValueError('require message must be exact str')
    if not condition:
        raise ValueError(message)


def _exact(value, name, low, high):
    require(type(value) is int and low <= value <= high,
            '%s must be an exact integer in [%d, %d]' % (name, low, high))
    return value


def sha256_file(path):
    require(type(path) is str or isinstance(path, Path),
            'path must be an exact path spelling')
    path = Path(path)
    require(path.is_file(), 'not a regular file: %s' % path)
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_at(handle, offset, size):
    offset = _exact(offset, 'file offset', 0, _U64)
    size = _exact(size, 'read size', 0, _U64)
    require(callable(getattr(handle, 'seek', None))
            and callable(getattr(handle, 'read', None)),
            'handle must be a readable file object')
    handle.seek(offset)
    data = handle.read(size)
    require(type(data) is bytes and len(data) == size,
            'short read at file offset 0x%x' % offset)
    return data


def _file_size(handle):
    require(callable(getattr(handle, 'seek', None))
            and callable(getattr(handle, 'tell', None)),
            'handle must be a seekable file object')
    handle.seek(0, 2)
    return handle.tell()


def parse_sections(handle):
    '''The one section table, keyed by its exact unique section names.'''
    size_bytes = _file_size(handle)
    require(size_bytes >= 64, 'file is shorter than an ELF64 header')
    header = read_at(handle, 0, 64)
    ident = header[:16]
    require(ident[:4] == b'\x7fELF', 'not an ELF file')
    require(ident[4] == 2, 'expected ELFCLASS64')
    require(ident[5] == 1, 'expected little-endian ELF')
    require(ident[6] == 1, 'expected EV_CURRENT identification')
    (e_type, e_machine, e_version, _entry, _phoff, shoff, _flags,
     ehsize, _phentsize, _phnum, shentsize, shnum,
     shstrndx) = struct.unpack_from('<HHIQQQIHHHHHH', header, 16)
    require(e_type in (2, 3), 'expected an executable or shared object')
    require(e_machine == 62, 'expected an x86-64 image')
    require(e_version == 1, 'expected EV_CURRENT')
    require(ehsize == 64, 'malformed ELF header size')
    require(shoff > 0, 'no section table')
    require(shentsize == 64, 'malformed section header entry size')
    require(shoff + shentsize <= size_bytes, 'section table is truncated')

    def section_header(index, table):
        fields = struct.unpack_from('<IIQQQQIIQQ', table, index * shentsize)
        return {'index': index, 'name_off': fields[0], 'type': fields[1],
                'flags': fields[2], 'addr': fields[3], 'offset': fields[4],
                'size': fields[5], 'link': fields[6], 'info': fields[7],
                'align': fields[8], 'entsize': fields[9]}

    first = section_header(0, read_at(handle, shoff, shentsize))
    # Extended numbering: the real counts live in header zero, and only
    # there; an out-of-range index is malformed, never a fallback.
    count = first['size'] if shnum == 0 else shnum
    require(0 < count <= (size_bytes - shoff) // shentsize,
            'section table does not fit the file')
    table = read_at(handle, shoff, shentsize * count)
    headers = [section_header(index, table) for index in range(count)]
    null = headers[0]
    require(null['name_off'] == 0 and null['type'] == _SHT_NULL
            and null['flags'] == 0 and null['addr'] == 0
            and null['offset'] == 0 and null['info'] == 0
            and null['align'] == 0 and null['entsize'] == 0,
            'section zero is not the null section')
    if shstrndx == _SHN_XINDEX:
        strtab_index = null['link']
    else:
        strtab_index = shstrndx
    require(0 < strtab_index < count, 'section name string table index '
            'is out of range')
    strtab = headers[strtab_index]
    require(strtab['type'] == _SHT_STRTAB and strtab['entsize'] == 0
            and not strtab['flags'] & _SHF_ALLOC,
            'section names do not come from a string table')
    require(strtab['size'] > 0
            and strtab['offset'] + strtab['size'] <= size_bytes,
            'section name string table is truncated')
    names = read_at(handle, strtab['offset'], strtab['size'])
    require(names[:1] == b'\x00' and names[-1:] == b'\x00',
            'section name string table is not NUL framed')
    out = {}
    for header_row in headers:
        align = header_row['align']
        require(align in (0, 1) or align & (align - 1) == 0,
                'section alignment is not a power of two')
        require(header_row['addr'] + header_row['size'] <= _U64 + 1,
                'section address range overflows')
        if header_row['type'] not in (_SHT_NULL, _SHT_NOBITS):
            require(header_row['offset'] + header_row['size'] <= size_bytes,
                    'section contents are truncated')
        if header_row['type'] == _SHT_RELA:
            require(header_row['entsize'] == 24,
                    'RELA section entry size is not one record')
        if header_row['type'] == _SHT_STRTAB:
            require(header_row['entsize'] == 0,
                    'string table carries an entry size')
        name_off = header_row['name_off']
        require(name_off < len(names), 'malformed section name offset')
        stop = names.find(b'\x00', name_off)
        require(stop >= 0, 'malformed section name offset')
        try:
            name = names[name_off:stop].decode('ascii')
        except UnicodeDecodeError:
            raise ValueError('section name is not exact ASCII')
        require(name == '' or all(33 <= ord(ch) <= 126 for ch in name),
                'section name is not a printable identity')
        require(name not in out, 'duplicate section name: %s' % name)
        out[name] = header_row
    return out


def _scan_blob(handle, sections, name):
    '''One allocated file-backed PROGBITS section, read whole.'''
    require(name in sections, 'missing section %s' % name)
    section = sections[name]
    require(section['type'] == _SHT_PROGBITS
            and bool(section['flags'] & _SHF_ALLOC)
            and section['entsize'] == 0,
            '%s is not an allocated PROGBITS section' % name)
    require(section['size'] > 0, 'empty section %s' % name)
    require(section['addr'] > 0, 'section %s is not mapped' % name)
    return section, read_at(handle, section['offset'], section['size'])


def _rela_counts(handle, sections):
    '''The one .rela.dyn, as exact records keyed by slot.'''
    require('.rela.dyn' in sections, 'missing section .rela.dyn')
    rela = sections['.rela.dyn']
    require(rela['type'] == _SHT_RELA and bool(rela['flags'] & _SHF_ALLOC)
            and rela['entsize'] == 24 and rela['info'] == 0,
            '.rela.dyn is not an allocated RELA section')
    linked = [row for row in sections.values()
              if row['index'] == rela['link']]
    require(len(linked) == 1 and linked[0]['type'] == _SHT_DYNSYM,
            '.rela.dyn is not linked to the dynamic symbol table')
    require(rela['size'] > 0 and rela['size'] % 24 == 0,
            '.rela.dyn is not whole RELA records')
    blob = read_at(handle, rela['offset'], rela['size'])
    entries = len(blob) // 24
    addend_counts = {}
    slots = set()
    for index in range(entries):
        slot, info, addend = struct.unpack_from('<QQq', blob, index * 24)
        require(slot > 0 and slot % 8 == 0,
                'relocation slot is not a cell address')
        require(slot not in slots, 'duplicate relocation slot')
        slots.add(slot)
        if (info & 0xffffffff) != R_X86_64_RELATIVE:
            continue
        require(info >> 32 == 0 and addend >= 0,
                'RELATIVE relocation carries a symbol or negative target')
        addend_counts[addend] = addend_counts.get(addend, 0) + 1
    return entries, addend_counts


def derive():
    '''Derive every recorded packet value from the pinned target bytes.'''
    require(isinstance(TARGET, Path) and TARGET.is_file(),
            'missing pinned target %s' % TARGET)
    size_bytes = TARGET.stat().st_size
    before = sha256_file(TARGET)
    require(before == EXPECTED_SHA256,
            'target digest mismatch before read: %s' % before)
    hits = []
    with open(TARGET, 'rb') as handle:
        sections = parse_sections(handle)
        blobs = dict((name, _scan_blob(handle, sections, name))
                     for name in SCAN_SECTIONS)
        for name in SCAN_SECTIONS:
            section, blob = blobs[name]
            start = 0
            while True:
                found = blob.find(LITERAL, start)
                if found < 0:
                    break
                hits.append({'va': '0x%x' % (section['addr'] + found),
                             'file_offset': '0x%x' % (section['offset'] + found),
                             'section': name,
                             'bytes_hex': blob[found:found + len(LITERAL)].hex()})
                start = found + 1
        entries, addend_counts = _rela_counts(handle, sections)
    after = sha256_file(TARGET)
    require(after == EXPECTED_SHA256,
            'target digest changed during read: %s' % after)
    require(TARGET.stat().st_size == size_bytes,
            'target size changed during read')
    printed = []
    for hit in hits[:PRINTED_HITS]:
        record = dict(hit)
        record['relative_slots'] = addend_counts.get(int(hit['va'], 16), 0)
        printed.append(record)
    return {
        'target': {'path': TARGET_REL, 'sha256': before, 'size_bytes': size_bytes},
        'captured_code_executed': False,
        'sections': dict([(name, {'va_start': '0x%x' % sections[name]['addr'],
                                  'va_end': '0x%x' % (sections[name]['addr'] + sections[name]['size']),
                                  'file_offset': '0x%x' % sections[name]['offset'],
                                  'size': sections[name]['size']})
                          for name in SCAN_SECTIONS]),
        'rela_dyn': {'entries': entries,
                     'relative_relocations': sum(addend_counts.values())},
        'literal': {'token': LITERAL.decode('ascii'),
                    'token_hex': LITERAL.hex(),
                    'length': len(LITERAL),
                    'occurrences': len(hits),
                    'printed_occurrences': printed},
    }


def load_evidence():
    require(isinstance(EVIDENCE, Path) and EVIDENCE.is_file(),
            'missing packet evidence file %s' % EVIDENCE)

    def exact_object(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, 'duplicate evidence key: %s' % key)
            out[key] = value
        return out

    def refuse_constant(value):
        raise ValueError('evidence carries a non-JSON constant: %s' % value)

    try:
        recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'),
                              object_pairs_hook=exact_object,
                              parse_constant=refuse_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError('evidence is not exact JSON: %s' % error)
    require(type(recorded) is dict, 'evidence record is not an object')
    return recorded


def _exact_equal(recorded, derived):
    '''Equality under exact spellings: bool/float never alias an int.'''
    if type(recorded) is not type(derived):
        return False
    if type(derived) is dict:
        return (set(recorded) == set(derived)
                and all(_exact_equal(recorded[key], derived[key])
                        for key in derived))
    if type(derived) is list:
        return (len(recorded) == len(derived)
                and all(_exact_equal(item, want)
                        for item, want in zip(recorded, derived)))
    return recorded == derived


def compare(recorded, derived):
    '''Return the list of fields whose saved value differs from the bytes.'''
    if not isinstance(recorded, dict):
        return ['evidence record']
    require(type(derived) is dict, 'derived record is not an object')
    problems = []
    if set(recorded) != set(derived):
        problems.append('evidence fields')
    if not _exact_equal(recorded.get('target'), derived.get('target')):
        problems.append('target identity')
    if recorded.get('captured_code_executed') is not False:
        problems.append('captured_code_executed')
    if not _exact_equal(recorded.get('sections'), derived.get('sections')):
        problems.append('section bounds')
    if not _exact_equal(recorded.get('rela_dyn'), derived.get('rela_dyn')):
        problems.append('rela.dyn counts')
    if not _exact_equal(recorded.get('literal'), derived.get('literal')):
        problems.append('literal record')
    return problems


def _flip_literal_byte(record):
    record['literal']['printed_occurrences'][0]['bytes_hex'] = '686c2d6e6f6466'


def _shift_second_va(record):
    record['literal']['printed_occurrences'][1]['va'] = '0x440f37'


def _claim_relative_slot(record):
    record['literal']['printed_occurrences'][2]['relative_slots'] = 1


def _drop_one_occurrence(record):
    record['literal']['occurrences'] = 4


def _add_relative_relocation(record):
    record['rela_dyn']['relative_relocations'] = record['rela_dyn']['relative_relocations'] + 1


def _shorten_rodata(record):
    record['sections']['.rodata']['va_end'] = '0xb9ea3f'


def _replace_digest(record):
    record['target']['sha256'] = '0' * 64


def _mark_executed(record):
    record['captured_code_executed'] = True


def _add_unrecorded_field(record):
    record['unverified_claim'] = 'not derived from pinned bytes'


CONTROLS = (('literal bytes', _flip_literal_byte),
            ('occurrence address', _shift_second_va),
            ('relative slot', _claim_relative_slot),
            ('occurrence count', _drop_one_occurrence),
            ('rela count', _add_relative_relocation),
            ('section bound', _shorten_rodata),
            ('target digest', _replace_digest),
            ('execution flag', _mark_executed),
            ('unrecorded field', _add_unrecorded_field))


def run_controls(derived):
    '''In-memory corruption controls: each altered copy must be rejected.'''
    require(type(derived) is dict and compare(derived, derived) == [],
            'derived record is not the exact inventory shape')
    literal = derived.get('literal')
    printed = literal.get('printed_occurrences') if type(literal) is dict else None
    sections = derived.get('sections')
    require(type(printed) is list and len(printed) >= PRINTED_HITS
            and type(sections) is dict and '.rodata' in sections,
            'derived record lacks the printed occurrences')
    for label, mutate in CONTROLS:
        altered = copy.deepcopy(derived)
        mutate(altered)
        require(bool(compare(altered, derived)),
                'corruption control was accepted: %s' % label)
    return len(CONTROLS)


def _output_report(out):
    """The derived.json path for --output, refused before mkdir.

    A subdirectory of the packet is still inside the evidence
    packet: the exact-directory check this replaces let
    PACKET/sub through, created it, and wrote derived.json into
    the pinned packet. And a report name hardlinked to a pinned
    input resolves to a different path on the same inode, so
    write_text would truncate the evidence/target it attests.
    Judge both before mkdir creates anything.
    """
    require(not out.is_file(), 'output is not a directory: %s' % out)
    packet = PACKET.resolve()
    resolved = out.resolve()
    require(resolved != packet and packet not in resolved.parents,
            'output would write into the evidence packet')
    report = out / 'derived.json'
    require(report.resolve() not in (EVIDENCE.resolve(),
                                     TARGET.resolve()),
            'output would overwrite a pinned input')
    for pinned in (EVIDENCE, TARGET):
        try:
            same = os.path.samefile(report, pinned)
        except OSError:
            same = False
        require(not same, 'output would overwrite a pinned input')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description='node #115 RE-015 literal inventory')
    parser.add_argument('--output', default='', help='directory for a derived report')
    args = parser.parse_args(argv)
    derived = derive()
    recorded = load_evidence()
    problems = compare(recorded, derived)
    controls = run_controls(derived)
    literal = derived['literal']
    print('target_sha256: %s' % derived['target']['sha256'])
    print('size_bytes: %d' % derived['target']['size_bytes'])
    for name in SCAN_SECTIONS:
        section = derived['sections'][name]
        print('section %s: va=%s..%s file_offset=%s size=%d' % (
            name, section['va_start'], section['va_end'],
            section['file_offset'], section['size']))
    print('rela_dyn_entries: %d relative_relocations: %d' % (
        derived['rela_dyn']['entries'], derived['rela_dyn']['relative_relocations']))
    print('literal %s: occurrences=%d' % (literal['token'], literal['occurrences']))
    for record in literal['printed_occurrences']:
        print('  va=%s file_offset=%s section=%s bytes=%s relative_slots=%d' % (
            record['va'], record['file_offset'], record['section'],
            record['bytes_hex'], record['relative_slots']))
    print('corruption_controls: %d' % controls)
    if problems:
        for problem in problems:
            print('mismatch: %s' % problem)
        return 1
    print('evidence_matches_pinned_bytes: True')
    if args.output:
        out = Path(args.output)
        report = _output_report(out)
        out.mkdir(parents=True, exist_ok=True)
        report.write_text(_exact_json_text(derived, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        print('wrote: %s' % report)
    return 0


if __name__ == '__main__':
    sys.exit(main())
