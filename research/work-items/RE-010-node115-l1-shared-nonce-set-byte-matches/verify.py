#!/usr/bin/env python3
"""Compare a rebuilt nonce-ring decoder with two node #115 FDEs.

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


MANIFEST_EXTERNAL = frozenset({'../../../src/l1-shared/tests/nonce_decode_115.rs', '../../../src/l1-shared/src/nonce_set/msgpack.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NAME, PANIC, SOURCE = b'NonceSetDe', b'nonce invariant', b'l1/src/nonce_set.rs'
# start, end, object, provider. The sibling is already registered by
# RE-010-node115-action-logic-byte-matches and is only a cross-check here.
DOWNSTREAM, DEFINING = 'l1_shared_nonces', 'nonces'
WINDOWS = [
    (0x2923C30, 0x2923D91, DOWNSTREAM, 0x17CA720),
    (0x5B07C50, 0x5B07DB1, DOWNSTREAM, 0x47C1BA0),
]
SIBLING = (0x4227D30, 0x4227E81, DEFINING, 0x2F44BA0)
FUNCTION = '<NonceSet as Deserialize>::deserialize'
SLOTS = {'core::panicking::panic_fmt': 0x1680E80, '_rjem_sdallocx': 0x635DE30}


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
    for tail in ('9panicking9panic_fmt',):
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
    target = Path(os.environ.get('L1_NONCE_TARGET_DIR', ROOT / 'work/target/l1-shared-nonces'))
    deps = target / 'release/deps'
    for old in deps.glob(f'{DOWNSTREAM}-*'):
        old.unlink()
    env = {**os.environ, 'CARGO_TARGET_DIR': str(target), 'RUSTFLAGS': '-C save-temps'}
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                    str(PACKET / 'harness/Cargo.toml')], env=env, check=True)
    result = {}
    for crate, size in ((DOWNSTREAM, 353), (DEFINING, 337)):
        found = set()
        # Objects are named <binary>-<hash>.<crate>[-<hash>].<unit>...
        for path in sorted(deps.glob(f'{DOWNSTREAM}-*.rcgu.o')):
            if path.name.split('.')[1].split('-')[0] != crate:
                continue
            for section, body, rels in functions(path):
                if demangle(section).endswith('for nonces::NonceSet>::deserialize') and len(body) == size:
                    found.add((body, json.dumps(rels)))
        need(len(found) == 1, f'{crate}: {len(found)} candidate bodies')
        body, rels = found.pop()
        result[crate] = body, json.loads(rels)
    return result


def destinations(image, start, relocations, provider):
    """Resolve every masked operand in the target and check what it reaches."""
    out, data = [], []
    for r in relocations:
        place = start + r['offset']
        disp, = struct.unpack('<i', image.read(place, 4))
        need(r['addend'] == -4, 'unexpected addend')
        va = place + disp + 4
        row = {'offset': r['offset'], 'symbol': r['symbol'], 'target': va}
        if r['kind'] == 9:
            row['resolved'] = image.relative.get(va)
            need(row['resolved'] == SLOTS[r['symbol']], f"{r['symbol']} slot reaches another function")
        elif r['kind'] == 2:
            data.append(va)
        elif r['symbol'].endswith('deserialize_newtype_struct'):
            need(va == provider, 'provider call reaches another function')
        else:
            need((r['symbol'], va) == ('_Unwind_Resume', 0x63F0A50), 'unexpected call')
        out.append(row)
    need(len(data) == 3 and len(out) == 7, 'unexpected operand count')
    name, message, location = data
    need(image.read(name, len(NAME)) == NAME, 'type name differs')
    need(image.read(message, len(PANIC)) == PANIC, 'panic message differs')
    path, size, line, column = image.relative.get(location), *struct.unpack('<QII', image.read(location + 8, 16))
    need(image.read(path, size) == SOURCE and (line, column) == (141, 13), 'source location differs')
    return out


def compare(image, extents, window, body, relocations):
    start, end, _, provider = window
    need(extents.get(start) == end, 'window is not a complete FDE')
    need(len(body) == end - start, 'extent mismatch')
    row = bp.compare(body, image.read(start, end - start), relocations)
    need(row['relocation_qualified'], 'non-relocation bytes differ')
    return row, destinations(image, start, relocations, provider)


def record(image, extents, window, built, offset):
    start, end, crate, _ = window
    body, relocations = built[crate]
    row, targets = compare(image, extents, window, body, relocations)
    return {'id': f'node115-fp-l1-nonce-set-de-rmp-{start:x}', 'start': start, 'end': end, 'size': end - start,
            'label': f'{FUNCTION} (rmp_serde slice, downstream crate copy)', 'crate': crate, 'function': FUNCTION,
            'location': 'l1/src/nonce_set.rs:141:13', 'target_body_sha256': sha(image.read(start, end - start)),
            'source_offset': offset, 'source_body_sha256': sha(body), 'raw_equal_bytes': row['raw_equal_bytes'],
            'relocation_bytes': row['relocation_bytes'],
            'equal_non_relocation_bytes': row['equal_non_relocation_bytes'],
            'non_relocation_bytes': row['non_relocation_bytes'], 'relocations': relocations, 'destinations': targets}


def generate(image, extents, built):
    bodies = built[DOWNSTREAM][0] + built[DEFINING][0]
    records = [record(image, extents, w, built, 0) for w in WINDOWS]
    sibling = record(image, extents, SIBLING, built, len(built[DOWNSTREAM][0]))
    sibling.update(id='cross-check only; registered as node115 window 0x4227d30 elsewhere',
                   label=f'{FUNCTION} (rmp_serde slice, defining crate copy)')
    total = {k: sum(r[k] for r in records) for k in ('size', 'raw_equal_bytes', 'relocation_bytes',
                                                     'equal_non_relocation_bytes', 'non_relocation_bytes')}
    document = {'work_item': PACKET.name, 'component': 'l1-shared', 'target_sha256': SHA256,
                'coordinate_system': 'ELF64 linked virtual address',
                'compiler': subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
                'window_count': len(records), 'totals': total, 'records': records, 'sibling': sibling}
    return bodies, json.dumps(document, indent=1) + '\n'


def rejected(action, message):
    try:
        action()
    except ValueError as error:
        need(message in str(error), f'control failed for another reason: {error}')
        return
    raise SystemExit(f'negative control accepted: {message}')


def main():
    check_manifest()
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
    stored = json.loads((PACKET / 'records.json').read_text())
    bodies = (PACKET / 'bodies.bin').read_bytes()
    need([(r['start'], r['end']) for r in stored['records']] == [w[:2] for w in WINDOWS], 'window list differs')
    for r, window in zip([*stored['records'], stored['sibling']], [*WINDOWS, SIBLING]):
        body = bodies[r['source_offset']:r['source_offset'] + r['size']]
        need(sha(body) == r['source_body_sha256'], 'stored body digest differs')
        row, targets = compare(image, extents, window, body, r['relocations'])
        need(targets == r['destinations'] and row['raw_equal_bytes'] == r['raw_equal_bytes'], 'stored record differs')
        print(f"{window[0]:#x}..{window[1]:#x} {r['crate']} {r['size']} B, raw {r['raw_equal_bytes']}, "
              f"non-relocation {r['equal_non_relocation_bytes']}/{r['non_relocation_bytes']}"
              + (' (cross-check)' if window is SIBLING else ''))
    r, window = stored['records'][0], WINDOWS[0]
    body, rels, other = bodies[:r['size']], r['relocations'], bodies[r['size']:]
    base = (image, extents, window)
    rejected(lambda: Image(image.data[:-1]), 'target digest')
    rejected(lambda: compare(*base, bytes([body[0] ^ 1]) + body[1:], rels), 'non-relocation')
    rejected(lambda: compare(*base, body, rels[1:]), 'non-relocation')
    rejected(lambda: compare(*base, other, stored['sibling']['relocations']), 'extent')
    rejected(lambda: compare(image, extents, (window[0], window[1] + 8, *window[2:]), body, rels), 'complete FDE')
    rejected(lambda: compare(image, extents, (*window[:3], WINDOWS[1][3]), body, rels), 'provider call')
    t = stored['totals']
    print(f"{stored['window_count']} FDEs, {t['size']} B, raw {t['raw_equal_bytes']}, non-relocation "
          f"{t['equal_non_relocation_bytes']}/{t['non_relocation_bytes']}; 6 negative controls rejected")


if __name__ == '__main__':
    main()
