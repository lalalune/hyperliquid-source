#!/usr/bin/env python3
"""Byte windows for #115 functions that the linked src/hl-node reproduces.

--build LABEL=ELF...  collect them from executables linked with --emit-relocs
(no option)           check records.json and bodies.bin against node #115
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
spec = importlib.util.spec_from_file_location(
    'linked_bodies', HERE.parent / 'RE-002-node115-integrated-node-linked-bodies/linked_bodies.py')
linked = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linked)
WIDTH = {1: 8, 24: 8}  # R_X86_64_64, R_X86_64_PC64; the other kinds used here patch 4 bytes


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text_relocations(elf):
    _, off, size = elf.sections['.rela.text']
    return {where: (info & 0xffffffff, addend)
            for where, info, addend in struct.iter_unpack('<QQq', elf.data[off:off + size])}


def build(runs, taken):
    """Functions of at least 32 bytes whose references correspond and that have no window."""
    target = linked.Elf(linked.TARGET)
    found, blob, offsets = {}, b'', {}
    for label, path in runs:
        ours = linked.Elf(path)
        relocations, symbols = text_relocations(ours), ours.symbols()
        _, pairs, _, fields = linked.match(ours, target)
        for start, hits in sorted(pairs.items()):
            size, code = ours.fdes[start], ours.body(start)
            if size < linked.SMALL:
                continue
            rows = [{'offset': at - start, 'kind': relocations[at][0], 'width': WIDTH.get(relocations[at][0], 4),
                     'addend': relocations[at][1]} for at in range(start, start + size) if at in relocations]
            if not {at for at, _ in fields[start]} <= {r['offset'] for r in rows}:
                raise ValueError(f'{start:#x}: operand without a relocation record')
            for hit in sorted(hits):
                if hit in taken or hit in found:
                    continue
                if code not in offsets:
                    offsets[code] = len(blob)
                    blob += code
                found[hit] = {
                    'start': hit, 'end': hit + size, 'build': label,
                    'symbol': re.sub(r'17h[0-9a-f]{16}E.*$', 'E', symbols[start]),
                    'source_offset': offsets[code], 'source_body_sha256': sha(code),
                    'target_body_sha256': sha(target.body(hit)), 'relocations': rows}
    return [found[k] for k in sorted(found)], blob


def check(doc, blob, target):
    for row in doc['records']:
        size = row['end'] - row['start']
        code = blob[row['source_offset']:row['source_offset'] + size]
        if target.fdes.get(row['start']) != size or sha(target.body(row['start'])) != row['target_body_sha256']:
            raise ValueError(f"{row['start']:#x}: not this #115 function")
        body = target.body(row['start'])
        if sha(code) != row['source_body_sha256']:
            raise ValueError(f"{row['start']:#x}: rebuilt body changed")
        mask = {r['offset'] + i for r in row['relocations'] for i in range(r['width'])}
        if any(a != b for i, (a, b) in enumerate(zip(code, body)) if i not in mask):
            raise ValueError(f"{row['start']:#x}: bodies differ outside relocations")
    return len(doc['records']), sum(r['end'] - r['start'] for r in doc['records'])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--build', nargs='+', metavar='LABEL=ELF')
    args = parser.parse_args()
    if args.build:
        taken = {row['start'] for row in linked.windows() if not str(row['evidence']).startswith(REL)}
        rows, blob = build([item.split('=', 1) for item in args.build], taken)
        (HERE / 'bodies.bin').write_bytes(blob)
        (HERE / 'records.json').write_text(json.dumps(
            {'schema_version': 1, 'target_sha256': linked.TARGET_SHA256, 'records': rows}, indent=1) + '\n')
    doc = json.loads((HERE / 'records.json').read_text())
    count, size = check(doc, (HERE / 'bodies.bin').read_bytes(), linked.Elf(linked.TARGET))
    print(f'{count} windows, {size} bytes equal #115 outside relocation fields')


if __name__ == '__main__':
    main()
