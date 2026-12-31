#!/usr/bin/env python3
"""Compare rebuilt named-MessagePack digest helpers with six node #115 FDEs.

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
UNWRAP = b'called `Result::unwrap()` on an `Err` value'
IV = struct.pack('<8I', 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
# start, end, harness binary, function, utils.rs line and column
WINDOWS = [
    (0x38D2920, 0x38D2AF8, 'blake3_pair', 'rmp_blake3', 28, 43),
    (0x38D2B00, 0x38D2CD8, 'blake3_pair', 'rmp_blake3', 28, 43),
    (0x38D2CE0, 0x38D2EE5, 'keccak_pair', 'rmp_keccak256', 19, 42),
    (0x38D2EF0, 0x38D30F5, 'keccak_pair', 'rmp_keccak256', 19, 42),
    (0x38D3100, 0x38D3305, 'keccak_pair', 'rmp_keccak256', 19, 42),
    (0x4E36AF0, 0x4E36D11, 'keccak_rows', 'rmp_keccak256', 19, 42),
]
# Final destinations of calls through relocated slots, keyed by compiled symbol.
SLOTS = {
    '_rjem_sdallocx': 0x635DE30,
    'core::result::unwrap_failed': 0x1680C30,
    'core::panicking::panic_in_cleanup': 0x1680CAB,
    'blake3::platform::Platform::detect': 0x160BEE0,
    'blake3::Hasher::update': 0x160B3A0,
    'blake3::Hasher::finalize': 0x160BCD0,
    '<tiny_keccak::keccak::Keccak as tiny_keccak::Hasher>::update': 0x5CDA910,
    '<tiny_keccak::keccak::Keccak as tiny_keccak::Hasher>::finalize': 0x5CDAD40,
}


def _strict_object_pairs_221_0104(pairs):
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
    for tail in ('6result13unwrap_failed', '9panicking16panic_in_cleanup'):
        if name.startswith('_R') and name.endswith(tail):
            return 'core::' + '::'.join(re.findall(r'\d+([a-z_]+)', tail))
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
    target = Path(os.environ.get('L1_HASH_TARGET_DIR', ROOT / 'work/target/l1-shared-hash'))
    deps = target / 'release/deps'
    bins = sorted({w[2] for w in WINDOWS})
    for name in bins:
        for old in deps.glob(f'{name}-*'):
            old.unlink()
    env = {**os.environ, 'CARGO_TARGET_DIR': str(target), 'RUSTFLAGS': '-C save-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                    str(PACKET / 'harness/Cargo.toml')], env=env, check=True)
    found = {}
    for _, _, name, function, _, _ in WINDOWS:
        for path in sorted(deps.glob(f'{name}-*.rcgu.o')):
            for section, body, rels in functions(path):
                if demangle(section).endswith(f'hashing::{function}'):
                    found.setdefault((name, function), set()).add((body, json.dumps(rels)))
    result = {}
    for key, values in found.items():
        # keccak_rows also holds the newtype user, a distinct payload type.
        sizes = {e - s for s, e, n, f, _, _ in WINDOWS if (n, f) == key}
        values = [v for v in values if len(v[0]) in sizes]
        need(len(values) == 1, f'{key}: {len(values)} candidate bodies')
        result[key] = (values[0][0], json.loads(values[0][1]))
    return result


def destinations(image, start, body, relocations, line, column):
    """Resolve every masked operand in the target and check what it reaches."""
    out, data_seen = [], []
    for r in relocations:
        place = start + r['offset']
        disp, = struct.unpack('<i', image.read(place, 4))
        need(r['addend'] == -4 or (r['addend'], place + disp + 4) == (12, 0x457AF0), 'unexpected addend')
        va = place + disp + 4
        row = {'offset': r['offset'], 'symbol': r['symbol'], 'target': va}
        if r['kind'] == 9:
            if r['symbol'] == 'memcpy':
                need(va in image.imported, 'memcpy slot is not imported')
            else:
                row['resolved'] = image.relative.get(va)
                need(row['resolved'] == SLOTS[r['symbol']], f"{r['symbol']} slot reaches another function")
        elif r['kind'] == 2:
            data_seen.append(va)
        out.append(row)
    drop = {r['target'] for r in out if 'drop_in_place' in r['symbol']}
    need(len(drop) == 1, 'error drop target is not unique')
    need(len({r['target'] for r in out if 'Unwind_Resume' in r['symbol']}) == 1, 'resume target is not unique')
    pending = list(data_seen)
    if 0x457AE0 in pending:
        pending.remove(0x457AE0)
        pending.remove(0x457AF0)
        need(image.read(0x457AE0, 32) == IV, 'BLAKE3 IV differs')
    need(len(pending) == 3, 'unexpected data operands')
    message, vtable, location = pending
    need(image.read(message, len(UNWRAP)) == UNWRAP, 'unwrap message differs')
    need(image.relative.get(vtable) in drop and image.read(vtable + 8, 16) == struct.pack('<QQ', 24, 8),
         'error vtable differs')
    path, size, at_line, at_column = (image.relative.get(location), *struct.unpack('<QII', image.read(location + 8, 16)))
    need(image.read(path, size) == b'l1/src/utils.rs' and (at_line, at_column) == (line, column),
         'source location differs')
    return out


def compare(image, extents, start, end, body, relocations, line, column):
    need(extents.get(start) == end, 'window is not a complete FDE')
    need(len(body) == end - start, 'extent mismatch')
    row = bp.compare(body, image.read(start, end - start), relocations)
    need(row['relocation_qualified'], 'non-relocation bytes differ')
    return row, destinations(image, start, body, relocations, line, column)


def generate(image, extents, built):
    bodies, offsets, records = b'', {}, []
    for start, end, name, function, line, column in WINDOWS:
        body, relocations = built[name, function]
        row, targets = compare(image, extents, start, end, body, relocations, line, column)
        if (name, function) not in offsets:
            offsets[name, function] = len(bodies)
            bodies += body
        kind = 'blake3' if function == 'rmp_blake3' else 'keccak'
        records.append({'id': f'node115-i3914-utils-rmp-{kind}-{start:x}', 'start': start, 'end': end, 'size': end - start, 'harness': name, 'function': function,
                        'location': f'l1/src/utils.rs:{line}:{column}',
                        'target_body_sha256': sha(image.read(start, end - start)),
                        'source_offset': offsets[name, function], 'source_body_sha256': sha(body),
                        'raw_equal_bytes': row['raw_equal_bytes'], 'relocation_bytes': row['relocation_bytes'],
                        'equal_non_relocation_bytes': row['equal_non_relocation_bytes'],
                        'non_relocation_bytes': row['non_relocation_bytes'],
                        'relocations': relocations, 'destinations': targets})
    total = {k: sum(r[k] for r in records) for k in ('size', 'raw_equal_bytes', 'relocation_bytes',
                                                     'equal_non_relocation_bytes', 'non_relocation_bytes')}
    document = {'work_item': PACKET.name, 'component': 'l1-shared', 'target_sha256': SHA256,
                'coordinate_system': 'ELF64 linked virtual address',
                'compiler': subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
                'window_count': len(records), 'totals': total, 'records': records}
    return bodies, json.dumps(document, indent=1) + '\n'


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
    stored = json.loads((PACKET / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_221_0104)
    bodies = (PACKET / 'bodies.bin').read_bytes()
    need([(r['start'], r['end']) for r in stored['records']] == [w[:2] for w in WINDOWS], 'window list differs')
    for r, (start, end, _, _, line, column) in zip(stored['records'], WINDOWS):
        body = bodies[r['source_offset']:r['source_offset'] + r['size']]
        need(sha(body) == r['source_body_sha256'], 'stored body digest differs')
        row, targets = compare(image, extents, start, end, body, r['relocations'], line, column)
        need(targets == r['destinations'] and row['raw_equal_bytes'] == r['raw_equal_bytes'], 'stored record differs')
        print(f"{start:#x}..{end:#x} {r['function']} {r['size']} B, raw {r['raw_equal_bytes']}, "
              f"non-relocation {r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']}")
    r, (start, end, _, _, line, column) = stored['records'][0], WINDOWS[0]
    body, rels = bodies[r['source_offset']:r['source_offset'] + r['size']], r['relocations']
    base = (image, extents, start, end)
    rejected(lambda: Image(image.data[:-1]), 'target digest')
    rejected(lambda: compare(*base, bytes([body[0] ^ 1]) + body[1:], rels, line, column), 'non-relocation')
    rejected(lambda: compare(*base, body, rels[1:], line, column), 'non-relocation')
    rejected(lambda: compare(*base, body + b'\xcc', rels, line, column), 'extent')
    rejected(lambda: compare(image, extents, start, end + 8, body, rels, line, column), 'complete FDE')
    rejected(lambda: compare(*base, body, rels, 19, 42), 'source location')
    t = stored['totals']
    print(f"{stored['window_count']} FDEs, {t['size']} B, raw {t['raw_equal_bytes']}, non-relocation "
          f"{t['equal_non_relocation_bytes']}/{t['non_relocation_bytes']}; 6 negative controls rejected")


if __name__ == '__main__':
    main()
