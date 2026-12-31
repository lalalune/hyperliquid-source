#!/usr/bin/env python3
"""Compare a rebuilt hard-link replacement helper with one node #115 FDE.

Default: check stored compiler output against the binary. --rebuild compiles the
harness again and requires the same bytes. --write regenerates records.json and
bodies.bin from a rebuild. The captured binary is read as data only.
"""
import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, FUNCTION, CRATE = 0x38D7F20, 0x38D80F7, 'hard_link_and_replace', 'l1_shared_hard_link'
TEMPLATE = b'\x1cutils_hard_link_and_replace/\xc0\x00'
# Final destination of every call, keyed by compiled symbol.
CALLS = {
    'std::sys::fs::metadata': 0x5C9C810,
    'std::sys::fs::hard_link': 0x5C9CCE0,
    'alloc::fmt::format::format_inner': 0x141E3A0,
    '<String as Display>::fmt': 0x37BE6F0,
    'anyhow::Error::from<io::Error>': 0x4303420,
    'base::unique_name': 0x1501360,
    'base::temporary_path': 0x1502F90,
    'base::create_parent': 0x15020F0,
    'base::rename': 0x1502DA0,
    '_rjem_sdallocx': 0x635DE30,
    '_Unwind_Resume': 0x63F0A50,
}
V0 = {'3std3sys2fs8metadata': 'std::sys::fs::metadata', '3std3sys2fs9hard_link': 'std::sys::fs::hard_link',
      '3fmt6format12format_inner': 'alloc::fmt::format::format_inner', '7Display3fmt': '<String as Display>::fmt'}


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        need(sha(data) == SHA256, 'target digest differs')
        self.data = data
        self.sections = sections(data)
        self.relative, self.imported = {}, set()
        for s in self.sections:
            if s['type'] == 4:
                for va, info, addend in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']]):
                    if info & 0xFFFFFFFF == 8:
                        self.relative[va] = addend
                    elif info & 0xFFFFFFFF == 6:
                        self.imported.add(va)

    def read(self, va, size):
        for s in self.sections:
            if s['address'] and s['type'] != 8 and s['address'] <= va and va + size <= s['address'] + s['size']:
                at = s['offset'] + va - s['address']
                return self.data[at:at + size]
        raise ValueError(f'unmapped {va:#x}')


def demangle(name):
    name = name.removeprefix('.text.')
    if name.startswith('_ZN'):
        out, i = [], 3
        while name[i].isdigit():
            n = re.match(r'\d+', name[i:]).group()
            i += len(n)
            out.append(name[i:i + int(n)])
            i += int(n)
        if re.fullmatch(r'h[0-9a-f]{16}', out[-1]):
            out.pop()
        text = '::'.join(out)
        for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$u20$', ' '), ('..', '::')):
            text = text.replace(a, b)
        return text.removeprefix('_')
    if 'anyhow5error' in name and '4from17h' in name:
        return 'anyhow::Error::from<io::Error>'
    for tail, text in V0.items():
        if name.startswith('_R') and name.endswith(tail):
            return text
    return name


def functions(path):
    """Yield (name, bytes, relocations) for each .text.* section of an ELF object."""
    obj = path.read_bytes()
    if obj[:4] != b'\x7fELF':
        return
    shoff, = struct.unpack_from('<Q', obj, 40)
    entry, count, names = struct.unpack_from('<HHH', obj, 58)
    table = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entry) for i in range(count)]

    def string(at):
        return obj[at:obj.index(b'\0', at)].decode()
    label = [string(table[names][4] + s[0]) for s in table]
    for i, s in enumerate(table):
        if s[1] != 1 or not label[i].startswith('.text.'):
            continue
        rels = []
        for r in table:
            if r[1] != 4 or r[7] != i:
                continue
            syms = table[r[6]]
            for offset, info, addend in struct.iter_unpack('<QQq', obj[r[4]:r[4] + r[5]]):
                st_name, _, _, shndx, _, _ = struct.unpack_from('<IBBHQQ', obj, syms[4] + 24 * (info >> 32))
                name = string(table[syms[6]][4] + st_name) if st_name else label[shndx]
                name = 'local data' if name.startswith(('.L', '.rodata', '.data')) or 'anon' in name else demangle(name)
                rels.append({'offset': offset, 'width': 4, 'kind': info & 0xFFFFFFFF,
                             'addend': addend, 'symbol': name})
        yield label[i], obj[s[4]:s[4] + s[5]], sorted(rels, key=lambda r: r['offset'])


def rebuild():
    target = Path(os.environ.get('L1_HARD_LINK_TARGET_DIR', ROOT / 'work/target/l1-shared-hard-link'))
    deps = target / 'release/deps'
    for old in deps.glob(f'{CRATE}-*'):
        old.unlink()
    env = {**os.environ, 'CARGO_TARGET_DIR': str(target), 'RUSTFLAGS': '-C save-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                    str(PACKET / 'harness/Cargo.toml')], env=env, check=True)
    found = {(body, json.dumps(rels)) for path in sorted(deps.glob(f'{CRATE}-*.rcgu.o'))
             for section, body, rels in functions(path) if demangle(section) == f'{CRATE}::{FUNCTION}'}
    need(len(found) == 1, f'{len(found)} candidate bodies')
    body, rels = found.pop()
    return body, json.loads(rels)


def destinations(image, relocations):
    """Resolve every masked operand in the target and check what it reaches."""
    out, data = [], []
    for r in relocations:
        place = START + r['offset']
        disp, = struct.unpack('<i', image.read(place, 4))
        need(r['addend'] == -4, 'unexpected addend')
        va = place + disp + 4
        row = {'offset': r['offset'], 'symbol': r['symbol'], 'target': va}
        if r['symbol'] == 'local data':
            data.append(va)
        else:
            if r['kind'] == 9:
                row['resolved'] = image.relative.get(va)
            need(row.get('resolved', va) == CALLS[r['symbol']], f"{r['symbol']} reaches another function")
        out.append(row)
    need(len(data) == 2 and {r['symbol'] for r in out} == {*CALLS, 'local data'}, 'unexpected operands')
    template, location = data
    need(image.read(template, len(TEMPLATE)) == TEMPLATE, 'format template differs')
    path, size, line, column = image.relative.get(location), *struct.unpack('<QII', image.read(location + 8, 16))
    need(image.read(path, size) == b'l1/src/utils.rs' and (line, column) == (121, 5), 'source location differs')
    return out


def compare(image, extents, end, body, relocations):
    need(extents.get(START) == end, 'window is not a complete FDE')
    need(len(body) == end - START, 'extent mismatch')
    row = bp.compare(body, image.read(START, end - START), relocations)
    need(row['relocation_qualified'], 'non-relocation bytes differ')
    return row, destinations(image, relocations)


def generate(image, extents, built):
    body, relocations = built
    row, targets = compare(image, extents, END, body, relocations)
    counts = {k: row[k] for k in ('raw_equal_bytes', 'relocation_bytes', 'equal_non_relocation_bytes',
                                  'non_relocation_bytes')}
    record = {'id': f'node115-fp-l1-utils-{START:x}', 'start': START, 'end': END, 'size': END - START,
              'label': f'l1/utils {FUNCTION} (l1/src/utils.rs:121:5)', 'function': FUNCTION,
              'location': 'l1/src/utils.rs:121:5', 'target_body_sha256': sha(image.read(START, END - START)),
              'source_offset': 0, 'source_body_sha256': sha(body), **counts,
              'relocations': relocations, 'destinations': targets}
    document = {'work_item': PACKET.name, 'component': 'l1-shared', 'target_sha256': SHA256,
                'coordinate_system': 'ELF64 linked virtual address',
                'compiler': subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
                'window_count': 1, 'totals': {'size': END - START, **counts}, 'records': [record]}
    return body, json.dumps(document, indent=1) + '\n'


def rejected(action, message):
    try:
        action()
    except ValueError as error:
        need(message in str(error), f'control failed for another reason: {error}')
        return
    raise SystemExit(f'negative control accepted: {message}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    options = parser.parse_args()
    image = Image(BINARY.read_bytes())
    extents = {f['start']: f['end'] for f in eh_frame_records(image.data, image.sections)[1]}
    if options.rebuild or options.write:
        bodies, text = generate(image, extents, rebuild())
        if options.write:
            (PACKET / 'bodies.bin').write_bytes(bodies)
            (PACKET / 'records.json').write_text(text)
        need(bodies == (PACKET / 'bodies.bin').read_bytes(), 'rebuilt bytes differ from bodies.bin')
        need(text == (PACKET / 'records.json').read_text(), 'rebuilt records differ from records.json')
        print('rebuild reproduces bodies.bin and records.json')
    stored = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    bodies = (PACKET / 'bodies.bin').read_bytes()
    record, = stored['records']
    rels = record['relocations']
    need((record['start'], record['end'], sha(bodies)) == (START, END, record['source_body_sha256']),
         'stored window or body digest differs')
    row, targets = compare(image, extents, END, bodies, rels)
    need(targets == record['destinations'] and row['raw_equal_bytes'] == record['raw_equal_bytes'],
         'stored record differs')
    swapped = [{**r, 'symbol': 'base::rename'} if r['symbol'] == 'base::create_parent' else r for r in rels]
    rejected(lambda: Image(image.data[:-1]), 'target digest')
    rejected(lambda: compare(image, extents, END, bytes([bodies[0] ^ 1]) + bodies[1:], rels), 'non-relocation')
    rejected(lambda: compare(image, extents, END, bodies, rels[1:]), 'non-relocation')
    rejected(lambda: compare(image, extents, END, bodies + b'\xcc', rels), 'extent')
    rejected(lambda: compare(image, extents, END + 9, bodies, rels), 'complete FDE')
    rejected(lambda: compare(image, extents, END, bodies, swapped), 'reaches another function')
    print(f"{START:#x}..{END:#x} {FUNCTION} {record['size']} B, raw {record['raw_equal_bytes']}, non-relocation "
          f"{record['equal_non_relocation_bytes']}/{record['non_relocation_bytes']}; 6 negative controls rejected")


if __name__ == '__main__':
    main()
