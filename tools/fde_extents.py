#!/usr/bin/env python3
"""Decode captured ELF64-LE .eh_frame FDE extents without executing or disassembling code."""
import argparse
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from elf_index import expected_unwind_count, sections, unwind_index
# Same one validated inventory reader as elf_index/reproduce; this module
# used to carry its own weaker copy (see elf_index).
from reproduce import load_inventory  # noqa: E402,F401  (re-exported)

ROOT = Path(__file__).resolve().parents[1]

# Only the encodings observed in the captured nodes are accepted; anything else fails closed.
PCREL_SDATA4 = 0x1b
INDIRECT_PCREL_SDATA4 = 0x9b
AUGMENTATION_CHARS = set('zRPLS')
INT3 = 0xcc
LIMITATIONS = ('An FDE extent is the unwind-described address range, not a validated function boundary. '
               'Split hot/cold parts get separate FDEs and code without unwind data has none. Gap classes are '
               'byte patterns only: other-byte gaps may hold NOP fill, data or code without FDEs. '
               'No component ownership or equivalence is established.')


def _exact_int(value, name):
    # bool/int-subclass spellings are not file offsets, addresses or
    # section fields: False read as offset 0 and True as SHT_PROGBITS.
    if type(value) is not int:
        raise ValueError(f'{name} must be an exact int')
    return value


def _window(data, pos, end):
    # The captured image is exact bytes (elf_index.sections requires
    # it) and the decode window lies inside it: a bytearray/list
    # spelling parsed as the image, and an end past the input read
    # off the end with IndexError/struct.error instead of failing
    # closed with ValueError like every other truncation here.
    if type(data) is not bytes:
        raise ValueError('input must be exact bytes')
    _exact_int(pos, 'pos')
    _exact_int(end, 'end')
    if not 0 <= pos <= end <= len(data):
        raise ValueError('decode window outside input')


def _section_field(section, name):
    # Read a section field under its exact stored key: a str-subclass
    # key hash-equal to the field name was read through dict lookup
    # as if it were the documented field.
    for key in section:
        if type(key) is str and key == name:
            return section[key]
    raise ValueError(f'section record is missing field {name!r}')


def uleb(data, pos, end):
    _window(data, pos, end)
    result = shift = 0
    while True:
        if pos >= end or shift > 63:
            raise ValueError('Truncated or oversized ULEB128')
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            if result >= 1 << 64:
                raise ValueError('Oversized ULEB128')
            return result, pos


def sleb(data, pos, end):
    _window(data, pos, end)
    result = shift = 0
    while True:
        if pos >= end or shift > 63:
            raise ValueError('Truncated or oversized SLEB128')
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7f) << shift
        shift += 7
        if byte < 0x80:
            value = result - (1 << shift) if byte & 0x40 else result
            if not -(1 << 63) <= value < 1 << 63:
                raise ValueError('Oversized SLEB128')
            return value, pos


def sdata4(data, pos, end):
    _window(data, pos, end)
    if pos + 4 > end:
        raise ValueError('Truncated encoded pointer')
    return struct.unpack_from('<i', data, pos)[0], pos + 4


def pcrel(data, pos, end, base_va, offset_base):
    """Apply a DW_EH_PE_pcrel|sdata4 value; a raw zero is a null pointer, as in libgcc."""
    _exact_int(base_va, 'base_va')
    _exact_int(offset_base, 'offset_base')
    raw, after = sdata4(data, pos, end)
    return (None if raw == 0 else base_va + pos - offset_base + raw), after


def parse_cie(data, start, body, end, va, base):
    if type(data) is not bytes:
        raise ValueError('input must be exact bytes')
    for name, value in (('start', start), ('body', body), ('end', end),
                        ('va', va), ('base', base)):
        _exact_int(value, name)
    # A negative body indexed the image from its end instead of
    # naming a record inside it.
    if not 0 <= start <= body or end > len(data) or va < 0 or base < 0:
        raise ValueError('CIE record outside input')
    if body >= end:
        raise ValueError(f'Truncated CIE record at {va + start - base:#x}')
    version = data[body]
    if version != 1:
        raise ValueError(f'Unsupported CIE version {version} at {va + start - base:#x}')
    terminator = data.find(b'\0', body + 1, end)
    if terminator < 0:
        raise ValueError('Unterminated CIE augmentation')
    try:
        augmentation = data[body + 1:terminator].decode('ascii')
    except UnicodeDecodeError:
        raise ValueError(f'Unsupported CIE augmentation {data[body + 1:terminator]!r}; do not guess')
    if (not augmentation.startswith('z') or set(augmentation) - AUGMENTATION_CHARS
            or len(set(augmentation)) != len(augmentation)):
        raise ValueError(f'Unsupported CIE augmentation {augmentation!r}; do not guess')
    pos = terminator + 1
    code_align, pos = uleb(data, pos, end)
    data_align, pos = sleb(data, pos, end)
    if pos >= end:
        raise ValueError('Truncated CIE')
    pos += 1  # Version 1 return-address register is one byte.
    aug_length, pos = uleb(data, pos, end)
    aug_end = pos + aug_length
    if aug_end > end:
        raise ValueError('CIE augmentation data outside record')
    cie = {'va': va + start - base, 'augmentation': augmentation, 'code_align': code_align,
           'data_align': data_align, 'fde_encoding': None, 'lsda_encoding': None, 'personality_slot': None}
    for char in augmentation[1:]:
        if char == 'S':
            continue
        if pos >= aug_end:
            raise ValueError('Truncated CIE augmentation data')
        encoding = data[pos]
        pos += 1
        if char == 'R':
            if encoding != PCREL_SDATA4:
                raise ValueError(f'Unsupported FDE pointer encoding {encoding:#x}')
            cie['fde_encoding'] = encoding
        elif char == 'L':
            if encoding != PCREL_SDATA4:
                raise ValueError(f'Unsupported LSDA encoding {encoding:#x}')
            cie['lsda_encoding'] = encoding
        else:  # 'P': record the indirect slot address; never dereference it.
            if encoding != INDIRECT_PCREL_SDATA4:
                raise ValueError(f'Unsupported personality encoding {encoding:#x}')
            cie['personality_slot'], pos = pcrel(data, pos, aug_end, va, base)
            if cie['personality_slot'] is not None and not 0 <= cie['personality_slot'] < (1 << 64):
                raise ValueError(f"Personality slot outside address space at {va + start - base:#x}")
    if pos != aug_end:
        raise ValueError('CIE augmentation length mismatch')
    if cie['fde_encoding'] is None:
        raise ValueError('CIE lacks an R pointer encoding; do not guess')
    return cie


def eh_frame_records(data, secs=None):
    """Return CIEs keyed by VA and FDEs in section order from a captured .eh_frame."""
    if type(data) is not bytes:
        raise ValueError('input must be exact bytes')
    # Only None means "read the section table": an explicit empty
    # list was silently replaced by sections(data), so a caller
    # handing over no sections got a parse of sections it never
    # supplied. Caller-supplied records are read exactly, as
    # sections() spells them; fields of sections other than the
    # .eh_frame record stay unread.
    if secs is None:
        secs = sections(data)
    elif type(secs) is not list:
        raise ValueError('secs must be an exact list')
    frames = []
    for section in secs:
        if type(section) is not dict:
            raise ValueError('section records must be exact dicts')
        name = _section_field(section, 'name')
        if type(name) is not str:
            raise ValueError('section name must be an exact str')
        if name == '.eh_frame':
            frames.append(section)
    if len(frames) > 1:
        raise ValueError('Duplicate section: .eh_frame')
    frame = frames[0] if frames else None
    if frame is not None:
        frame = {field: _exact_int(_section_field(frame, field), field)
                 for field in ('type', 'flags', 'address', 'offset', 'size')}
    # The unwind image is the loaded PROGBITS section its name claims
    # (elf_index._is_alloc_progbits): a NOTE or non-alloc section
    # answering for .eh_frame is not the unwind image, and direct
    # readers of this function never pass through unwind_index.
    if frame is None or frame['type'] != 1 or not frame['flags'] & 2:
        raise ValueError('No .eh_frame contents')
    if (frame['address'] < 0 or frame['offset'] < 0 or frame['size'] < 0
            or frame['offset'] + frame['size'] > len(data)):
        raise ValueError('.eh_frame section outside file')
    base, limit, va = frame['offset'], frame['offset'] + frame['size'], frame['address']
    cies, fdes, pos, terminated = {}, [], base, False
    while pos < limit:
        if pos + 4 > limit:
            raise ValueError('Truncated .eh_frame length')
        length = struct.unpack_from('<I', data, pos)[0]
        if length == 0:
            terminated = True
            if any(data[pos + 4:limit]):
                raise ValueError('Non-zero bytes after .eh_frame terminator')
            break
        if length == 0xffffffff:
            raise ValueError('64-bit DWARF .eh_frame records are unsupported; do not guess')
        body, end = pos + 8, pos + 4 + length
        if length < 4 or end > limit:
            raise ValueError(f'.eh_frame record outside section at {va + pos - base:#x}')
        cie_delta = struct.unpack_from('<I', data, pos + 4)[0]
        if cie_delta == 0:
            cie = parse_cie(data, pos, body, end, va, base)
            cies[cie['va']] = cie
        else:
            cie_va = va + pos + 4 - base - cie_delta
            cie = cies.get(cie_va)
            if cie is None:
                raise ValueError(f'FDE at {va + pos - base:#x} names no preceding CIE')
            begin, after = pcrel(data, body, end, va, base)
            if begin is None:
                raise ValueError(f'FDE at {va + pos - base:#x} has a null start')
            if not 0 <= begin < (1 << 64):
                raise ValueError(f'FDE start outside address space at {va + pos - base:#x}')
            pc_range, after = sdata4(data, after, end)
            if pc_range < 0:
                raise ValueError('Negative FDE range')
            if begin + pc_range > (1 << 64):
                raise ValueError(f'FDE extent outside address space at {va + pos - base:#x}')
            lsda = None
            aug_length, after = uleb(data, after, end)
            aug_end = after + aug_length
            if aug_end > end:
                raise ValueError('FDE augmentation data outside record')
            if cie['lsda_encoding'] is not None:
                lsda, after = pcrel(data, after, aug_end, va, base)
                if lsda is not None and not 0 <= lsda < (1 << 64):
                    raise ValueError(f'LSDA pointer outside address space at {va + pos - base:#x}')
            if after != aug_end:
                raise ValueError('FDE augmentation length mismatch')
            fdes.append({'fde': va + pos - base, 'cie': cie_va, 'start': begin, 'end': begin + pc_range, 'lsda': lsda})
        pos = end
    if not terminated:
        raise ValueError('.eh_frame lacks a zero terminator')
    return cies, fdes


def is_int3_fill(data, section, start, end):
    if type(data) is not bytes:
        raise ValueError('input must be exact bytes')
    if type(section) is not dict:
        raise ValueError('section record must be an exact dict')
    section_offset = _exact_int(_section_field(section, 'offset'), 'offset')
    section_address = _exact_int(_section_field(section, 'address'), 'address')
    _exact_int(start, 'start')
    _exact_int(end, 'end')
    # A range past the file sliced short and merely compared unequal,
    # classifying bytes the image does not hold.
    offset = section_offset + start - section_address
    if (section_offset < 0 or section_address < 0 or end < start
            or offset < 0 or offset + end - start > len(data)):
        raise ValueError('gap range outside input')
    return data[offset:offset + end - start].count(INT3) == end - start


def fde_extents(data):
    secs, table = unwind_index(data)
    cies, fdes = eh_frame_records(data, secs)
    frame = next(s for s in secs if s['name'] == '.eh_frame')
    header = next(s for s in secs if s['name'] == '.eh_frame_hdr')
    frame_ptr = header['address'] + 4 + struct.unpack_from('<i', data, header['offset'] + 4)[0]
    if frame_ptr != frame['address']:
        raise ValueError('.eh_frame_hdr eh_frame_ptr does not name .eh_frame')
    # SHT_NOBITS sections have no file contents, so an executable one cannot
    # back FDE extents or gap byte classification (cf. elf_index.unwind_index).
    executable = [s for s in secs if s['type'] != 8 and s['flags'] & 4 and s['size']]
    except_tables = [s for s in secs if s['name'] == '.gcc_except_table']
    if len(except_tables) > 1:
        raise ValueError('Duplicate section: .gcc_except_table')
    except_table = except_tables[0] if except_tables else None
    by_va = {f['fde']: f for f in fdes}
    if len(by_va) != len(fdes):
        raise ValueError('Duplicate FDE record addresses')
    referenced, start_mismatch = set(), 0
    for row in table:
        fde = by_va.get(row['fde'])
        if fde is None:
            raise ValueError(f"Unwind table entry {row['index']} does not name an FDE record")
        if row['fde'] in referenced:
            raise ValueError(f"FDE {row['fde']:#x} is indexed more than once")
        referenced.add(row['fde'])
        start_mismatch += row['start'] != fde['start']
        fde['index'], fde['next_index_upper_bound'] = row['index'], row['next_index_upper_bound']
    counts = collections.Counter()
    for fde in fdes:
        section = next((s for s in executable if s['address'] <= fde['start'] < s['address'] + s['size']), None)
        if section is None:
            raise ValueError(f"FDE start outside executable sections: {fde['start']:#x}")
        fde['section'] = section['name']
        counts['extent_crosses_section_end'] += fde['end'] > section['address'] + section['size']
        counts['zero_length'] += fde['end'] == fde['start']
        if fde['lsda'] is not None:
            counts['with_lsda'] += 1
            if except_table is None or not except_table['address'] <= fde['lsda'] < except_table['address'] + except_table['size']:
                counts['lsda_outside_gcc_except_table'] += 1
        if 'index' in fde:
            counts['end_equals_next_index_upper_bound'] += fde['end'] == fde['next_index_upper_bound']
            counts['end_exceeds_next_index_upper_bound'] += fde['end'] > fde['next_index_upper_bound']
    ordered = sorted(fdes, key=lambda f: (f['start'], f['end'], f['fde']))
    for previous, current in zip(ordered, ordered[1:]):
        counts['duplicate_start'] += current['start'] == previous['start']
    # Sweep each section with the running covered end, so nested or overlapping
    # extents never produce a false gap or double-counted coverage.
    gaps, gap_counts, covered = [], collections.Counter(), collections.Counter()
    edges = {}
    for section in executable:
        name, lower, upper = section['name'], section['address'], section['address'] + section['size']
        inside = [f for f in ordered if f['section'] == name]
        reach = None  # Running maximum covered end within this section.
        for fde in inside:
            if reach is None:
                reach = fde['start']
            elif fde['start'] < reach:
                counts['starts_inside_earlier_extent'] += 1
            elif fde['start'] > reach:
                int3 = is_int3_fill(data, section, reach, fde['start'])
                gaps.append({'start': reach, 'end': fde['start'], 'section': name, 'int3_only': int3})
                kind = 'int3_only' if int3 else 'other_bytes'
                gap_counts[f'{kind}_gaps'] += 1
                gap_counts[f'{kind}_bytes'] += fde['start'] - reach
            end = min(fde['end'], upper)
            covered[name] += max(0, end - max(fde['start'], reach))
            reach = max(reach, end)
        edges[name] = ((inside[0]['start'] - lower, upper - reach) if inside else (section['size'], 0))
    summary = {
        'binary_sha256': hashlib.sha256(data).hexdigest(),
        'cie_records': len(cies),
        'cie_augmentations': dict(sorted(collections.Counter(c['augmentation'] for c in cies.values()).items())),
        'fde_records': len(fdes),
        'unwind_table_entries': len(table),
        'fde_records_not_in_unwind_table': len(fdes) - len(referenced),
        'unwind_start_differs_from_fde_start': start_mismatch,
        'unique_fde_starts': len({f['start'] for f in fdes}),
        **{k: counts[k] for k in ['duplicate_start', 'zero_length', 'starts_inside_earlier_extent', 'extent_crosses_section_end',
                                  'end_equals_next_index_upper_bound', 'end_exceeds_next_index_upper_bound',
                                  'with_lsda', 'lsda_outside_gcc_except_table']},
        'same_section_gaps': {k: gap_counts[k] for k in ['int3_only_gaps', 'int3_only_bytes', 'other_bytes_gaps', 'other_bytes_bytes']},
        'executable_sections': {s['name']: {'section_bytes': s['size'], 'fde_covered_bytes': covered[s['name']],
                                            'bytes_before_first_fde': edges[s['name']][0],
                                            'bytes_after_last_fde': edges[s['name']][1]}
                                for s in executable},
        'limitations': LIMITATIONS,
    }
    return summary, ordered, gaps


def _path(value, what):
    if not isinstance(value, (str, os.PathLike)) or not os.fspath(value):
        raise ValueError(f'Invalid {what} path: {value!r}')
    return Path(value)


def _check_expected(expected_count, expected_artifact):
    # The retained count and artifact identity are exact values, never
    # bool/float spellings of them, and a malformed artifact record is
    # a ValueError here, not a bare KeyError traceback in main().
    if expected_count is not None and (type(expected_count) is not int
                                       or expected_count < 0):
        raise ValueError(f'Invalid expected unwind count: {expected_count!r}')
    if expected_artifact is None:
        return
    size = expected_artifact.get('size') if isinstance(expected_artifact, dict) else None
    digest = expected_artifact.get('sha256') if isinstance(expected_artifact, dict) else None
    if (type(size) is not int or size < 0 or not isinstance(digest, str)
            or len(digest) != 64
            or any(ch not in '0123456789abcdef' for ch in digest)):
        raise ValueError('Invalid expected artifact identity')


def generate(binary, prefix, *, expected_count=None, expected_artifact=None):
    binary = _path(binary, 'binary')
    prefix = _path(prefix, 'output prefix')
    if not prefix.name:
        raise ValueError(f'Invalid output prefix path: {prefix}')
    _check_expected(expected_count, expected_artifact)
    # Append the suffixes instead of replacing one: with_suffix dropped
    # a dotted prefix's last component, so 'a.b' and 'a.c' wrote the
    # same a.tsv/a.json, and a prefix naming the binary overwrote it.
    tsv = prefix.with_name(prefix.name + '.tsv')
    gaps_path = prefix.with_name(prefix.name + '-gaps.tsv')
    summary_path = prefix.with_name(prefix.name + '.json')
    if binary.resolve() in (tsv.resolve(), gaps_path.resolve(), summary_path.resolve()):
        raise ValueError('FDE output would overwrite the binary')
    data = binary.read_bytes()
    if expected_artifact is not None and (len(data) != expected_artifact['size']
            or hashlib.sha256(data).hexdigest() != expected_artifact['sha256']):
        raise ValueError(f'Artifact size/SHA-256 mismatch: {binary}')
    summary, ordered, gaps = fde_extents(data)
    if expected_count is not None and summary['unwind_table_entries'] != expected_count:
        raise ValueError('Parsed unwind count differs from retained inventory')
    prefix.parent.mkdir(parents=True, exist_ok=True)
    with tsv.open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['start_va', 'end_va', 'size', 'section', 'fde_va', 'cie_va', 'lsda_va', 'unwind_index'])
        for f in ordered:
            writer.writerow([hex(f['start']), hex(f['end']), f['end'] - f['start'], f['section'], hex(f['fde']),
                             hex(f['cie']), '' if f['lsda'] is None else hex(f['lsda']), f.get('index', '')])
    with gaps_path.open('w', newline='') as handle:
        writer = csv.writer(handle, delimiter='\t', lineterminator='\n')
        writer.writerow(['start_va', 'end_va', 'size', 'section', 'int3_only'])
        for g in gaps:
            writer.writerow([hex(g['start']), hex(g['end']), g['end'] - g['start'], g['section'], str(g['int3_only']).lower()])
    summary_path.write_bytes((json.dumps(summary, indent=2) + '\n').encode())
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--release', choices=['115'], required=True)
    p.add_argument('--output-dir', type=Path, default=ROOT / 'work/index')
    args = p.parse_args()
    from artifacts import check, manifest_item
    rel = f'artifacts/node/{args.release}/hl-node'
    inventory = f'research/imported/hl-node-{args.release}.inventory.json'
    prefix = f'node-{args.release}-fde'
    item = manifest_item(ROOT, rel)
    check(ROOT / rel, item)
    expected = expected_unwind_count(ROOT / inventory)
    summary = generate(ROOT / rel, args.output_dir / prefix,
                       expected_count=expected, expected_artifact=item)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as error:
        print(f'fde_extents: {error}', file=sys.stderr)
        raise SystemExit(1)
