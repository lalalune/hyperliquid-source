#!/usr/bin/env python3
"""RE-012 #3927: the format templates that only node-runtime functions of node #115 use, compared with what rustc emits for
the same `format_args!`. The captured binary is read as data and never run.

  templates.py --scan         find the templates of #115 and their users (target.json)
  templates.py --build DIR    write probe.rs, compile it, and write probe.bin and records.json
  templates.py --verify       recheck records.json, probe.bin and probe.rs against #115
  templates.py --register     register one data window per template

A template of Rust 1.95 is a string of pieces with a zero byte at its end: a length up to 127 and that many bytes of text, or
0xc0 for a placeholder `{}`. 0x80 begins a longer text, with a length of two bytes. Any other piece has options and is refused.
"""
import argparse
import bisect
import csv
import hashlib
import importlib.util
import io
import json
import struct
import subprocess
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
SHARD = 'research/data-windows/fp-node-runtime-format-templates.json'
INVENTORY = 'research/work-items/RE-012-node115-node-runtime-function-inventory/inventory.tsv'
spec = importlib.util.spec_from_file_location(
    'relocation_audit', ROOT / 'research/work-items/RE-005-node115-serialization-relocation-audit/verify.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def load():
    data = base.BINARY.read_bytes()
    if base.sha(data) != base.SHA256:
        raise SystemExit('node #115 digest mismatch')
    return base.Image(data)


def decode(data):
    """The pieces of the template at the start of `data` (None is `{}`), and its size."""
    pieces, at = [], 0
    while True:
        head = data[at]
        at += 1
        if head == 0:
            return pieces, at
        if head == 0xc0:
            pieces.append(None)
            continue
        if head > 0x80:
            raise ValueError('a piece with options')
        if head == 0x80:
            head = struct.unpack_from('<H', data, at)[0]
            at += 2
        text = data[at:at + head]
        if len(text) != head:
            raise ValueError('past the end')
        pieces.append(text.decode())
        at += head


def is_template(pieces):
    text = ''.join(p for p in pieces if p is not None)
    return None in pieces and text and all(c.isprintable() or c == '\n' for c in text)


def source_text(pieces):
    """The literal of `format_args!`."""
    text = ''.join('{}' if p is None else p.replace('{', '{{').replace('}', '}}') for p in pieces)
    return json.dumps(text, ensure_ascii=False, sort_keys=True)


def fields(image, start):
    """The addresses that the operands of a function reach directly."""
    code = image.read(start, sum(image.fde[start]))
    found, _ = base.decode_fields(code, start)
    return {i.address + i.size + struct.unpack_from('<i', code, o)[0] for o, (i, _) in found.items()}


def scan(image):
    import numpy
    with open(ROOT / INVENTORY) as rows:
        counted = {int(r['start_va'], 16) for r in csv.DictReader(rows, delimiter='\t') if r['set'] in 'ABC'}
    found = {}
    for start in sorted(counted):
        for va in fields(image, start):
            if image.section_of(va) != '.rodata' or va in found or image.read(va - 1, 1) != b'\0':
                continue
            section = next(s for s in image.secs if s['name'] == '.rodata')
            try:
                pieces, size = decode(image.read(va, min(2000, section['address'] + section['size'] - va)))
            except (ValueError, IndexError):
                continue
            if is_template(pieces):
                found[va] = (pieces, size)
    # Every place in .text whose four bytes would reach a template from an operand with no immediate after it.
    text = next(s for s in image.secs if s['name'] == '.text')
    code = image.data[text['offset']:text['offset'] + text['size']]
    starts, users = sorted(image.fde), defaultdict(set)
    for shift in range(4):
        disp = numpy.frombuffer(code[shift:shift + (len(code) - shift) // 4 * 4], dtype='<i4').astype(numpy.int64)
        place = text['address'] + shift + 4 * numpy.arange(len(disp), dtype=numpy.int64)
        hit = numpy.isin(place + 4 + disp, numpy.array(sorted(found)))
        for at, va in zip(place[hit], (place + 4 + disp)[hit]):
            users[int(va)].add(starts[bisect.bisect_right(starts, int(at)) - 1])
    index = json.loads((ROOT / 'research/data-windows.json').read_text())
    taken = [w for p in index['shards'] if p != SHARD for w in json.loads((ROOT / p).read_text())['data_windows']]
    taken = sorted((w['address'], w['address'] + w['size']) for w in taken + index['data_windows'])
    rows, shared, covered = [], 0, 0
    for va, (pieces, size) in sorted(found.items()):
        at = bisect.bisect_left(taken, (va + size, 0)) - 1
        if at >= 0 and taken[at][1] > va:
            covered += 1
        elif not users[va] <= counted:
            shared += 1
        else:
            rows.append(dict(address=hex(va), size=size, text=source_text(pieces), users=[hex(u) for u in sorted(users[va])],
                             target_body_sha256=base.sha(image.read(va, size))))
    doc = dict(target_sha256=base.SHA256, functions=len(counted), templates=len(found), covered=covered,
               shared=shared, records=rows)
    (HERE / 'target.json').write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + '\n')
    print('%d functions reach %d templates: %d have a data window, %d have other users too, %d are left'
          % (len(counted), len(found), covered, shared, len(rows)))


def probe(rows):
    out = ['// Written by templates.py from target.json. One function per template.', 'use std::fmt::{Display, Result, Write};', '']
    for r in rows:
        number = r['text'].replace('{{', '').replace('}}', '').count('{}')
        names = ['a%d' % i for i in range(number)]
        out += ['#[unsafe(no_mangle)]', 'pub fn t_%s(out: &mut dyn Write, [%s]: [&dyn Display; %d]) -> Result {'
                % (r['address'][2:], ', '.join(names), number),
                '    out.write_fmt(format_args!(%s, %s))' % (r['text'], ', '.join(names)), '}', '']
    return '\n'.join(out)


def compiled(path):
    """What each function of the object refers to in the mergeable strings."""
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    symbols, found = elf.get_section_by_name('.symtab'), {}
    for rela in elf.iter_sections():
        if rela['sh_type'] != 'SHT_RELA' or '.text.' not in rela.name:
            continue
        name = rela.name.rsplit('.t_', 1)[-1]
        for r in rela.iter_relocations():
            symbol = symbols.get_symbol(r['r_info_sym'])
            if not isinstance(symbol['st_shndx'], int):
                continue
            section = elf.get_section(symbol['st_shndx'])
            if section.name.startswith('.rodata.str1.1'):
                # The operand ends with its field, so the addend is four less than the offset.
                data = section.data()[symbol['st_value'] + r['r_addend'] + 4:]
                found.setdefault(name, []).append(data[:decode(data)[1]])
    return found


def build(image, directory):
    target = json.loads((HERE / 'target.json').read_text())
    directory.mkdir(parents=True)
    (HERE / 'probe.rs').write_text(probe(target['records']))
    subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--crate-type=lib', '--crate-name=probe', '--emit=obj',
                    '-Copt-level=3', '-Ccodegen-units=1', '-o', str(directory / 'probe.o'),
                    str(HERE / 'probe.rs')], check=True)
    found, blob, rows = compiled(directory / 'probe.o'), b'', []
    for r in target['records']:
        bodies = found.get(r['address'][2:], [])
        if len(bodies) != 1:
            raise ValueError('%s: %d templates' % (r['address'], len(bodies)))
        rows.append(dict(r, source_offset=len(blob), source_body_sha256=base.sha(bodies[0])))
        blob += bodies[0]
        if len(bodies[0]) != r['size']:
            raise ValueError('%s: %d bytes for %d' % (r['address'], len(bodies[0]), r['size']))
    (HERE / 'probe.bin').write_bytes(blob)
    doc = dict(target_sha256=base.SHA256, probe_sha256=base.sha(blob), records=rows)
    (HERE / 'records.json').write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + '\n')
    print(len(rows), 'templates compiled,', len(blob), 'B')


def differences(image, doc, blob):
    """The records that do not hold."""
    bad = []
    for r in doc['records']:
        va, body = int(r['address'], 16), blob[r['source_offset']:r['source_offset'] + r['size']]
        target = image.read(va, r['size'])
        ok = body == target and base.sha(target) == r['target_body_sha256'] and image.read(va - 1, 1) == b'\0'
        try:
            pieces, size = decode(body)
        except (ValueError, IndexError):
            pieces, size = [], 0
        if not ok or size != r['size'] or source_text(pieces) != r['text']:
            bad.append(r['address'])
    return bad


def verify(image):
    doc, blob = json.loads((HERE / 'records.json').read_text()), (HERE / 'probe.bin').read_bytes()
    if base.sha(blob) != doc['probe_sha256'] or (HERE / 'probe.rs').read_text() != probe(doc['records']):
        raise SystemExit('FAIL: probe')
    bad = differences(image, doc, blob)
    reach = {u: fields(image, int(u, 16)) for u in {u for r in doc['records'] for u in r['users']}}
    unused = [r['address'] for r in doc['records'] if not r['users']
              or any(int(r['address'], 16) not in reach[u] for u in r['users'])]
    if bad or unused:
        raise SystemExit('FAIL: different %s, not used %s' % (bad, unused))
    # One changed byte in each template: its first length or placeholder, and its end.
    missed = 0
    for r in doc['records']:
        for at in (0, r['size'] - 1):
            other = bytearray(blob)
            other[r['source_offset'] + at] ^= 1
            missed += r['address'] not in differences(image, dict(records=[r]), bytes(other))
    if missed:
        raise SystemExit('FAIL: %d changed bytes not noticed' % missed)
    size = sum(r['size'] for r in doc['records'])
    print('%d of %d templates equal, %d B; %d functions use them; %d changed bytes noticed'
          % (len(doc['records']), len(doc['records']), size, len(reach), 2 * len(doc['records'])))
    return len(doc['records']), size


def register():
    doc, windows = json.loads((HERE / 'records.json').read_text()), []
    for r in doc['records']:
        va = int(r['address'], 16)
        windows.append(dict(
            id='node115-node-runtime-template-%x' % va, target='node115', component='node-runtime',
            label='format template %s (%#x)' % (r['text'], va), section='.rodata', address=va, size=r['size'],
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=REL + '/probe.bin', encoding='binary', offset=r['source_offset'], length=r['size'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Rust 1.95.0 probe: format_args! with the same text; a string of .rodata.str1.1',
            boundary_basis='Starts where an operand of a node-runtime function points, after a zero byte, and ends with the zero byte of the template',
            evidence=REL + '/records.json', relocations=None))
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=windows),
                                         separators=(',', ':'), ensure_ascii=False, sort_keys=True) + '\n')
    path = ROOT / 'research/data-windows.json'
    index = json.loads(path.read_text())
    if SHARD not in index['shards']:
        index['shards'].append(SHARD)
    for name in ('probe.bin', 'records.json'):
        index['evidence_sha256'][REL + '/' + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    path.write_text(json.dumps(index, indent=2, sort_keys=True) + '\n')
    print('registered', len(windows), 'data windows', sum(w['size'] for w in windows), 'B')


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--scan', action='store_true')
    mode.add_argument('--build', type=Path)
    mode.add_argument('--verify', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = parser.parse_args()
    if args.register:
        return register()
    image = load()
    if args.scan:
        scan(image)
    elif args.build:
        build(image, args.build.resolve())
    else:
        verify(image)


if __name__ == '__main__':
    main()
