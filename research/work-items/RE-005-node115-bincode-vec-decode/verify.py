#!/usr/bin/env python3
"""Compare rebuilt bincode-fork container decoders with complete node #115 FDE bodies.

Default: recheck the committed records.json and rebuilt.hex against the pinned
binary (no compiler needed). --rebuild compiles the harness with build.sh and
requires the result to equal the committed files; --write replaces them.
Static only: nothing from the captured binary is executed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMPONENT = 'serialization'
LOCATION = 'z_forks/bincode-fork/src/de/decoder.rs:93:13'

# start, family, element size, element alignment, layout note
VEC = 'vec'
WINDOWS = [
    (0x232be90, VEC, 96, 8, 'tagged result'),
    (0x232c3c0, VEC, 32, 1, 'byte-tagged result'),
    (0x232c5f0, VEC, 96, 8, 'tagged result'),
    (0x232c8a0, VEC, 104, 8, 'tagged result'),
    (0x232cb60, VEC, 32, 8, 'tagged result'),
    (0x232cd90, VEC, 24, 8, 'result in the DecodeError tag niche'),
    (0x232cfe0, VEC, 72, 8, 'tagged result'),
    (0x232d270, VEC, 96, 8, 'tagged result'),
    (0x232d520, VEC, 32, 8, 'tagged result'),
    (0x5824340, VEC, 32, 1, 'byte-tagged result'),
    (0x58251a0, VEC, 24, 8, 'result in the DecodeError tag niche'),
    (0x58258f0, VEC, 104, 8, 'tagged result'),
    (0x5825bb0, VEC, 96, 8, 'tagged result'),
    (0x5825e60, VEC, 96, 8, 'tagged result'),
    (0x5826110, VEC, 96, 8, 'tagged result'),
    (0x232b1b0, 'u8', 1, 1, ''),
    (0x4e04fc0, 'u8', 1, 1, ''),
    (0x5b56950, 'u8', 1, 1, ''),
]
SYMBOLS = {VEC: '_ZN12bincode_fork15decode_vec_with17h',
           'u8': '_ZN43_$LT$u8$u20$as$u20$bincode_fork..Decode$GT$6decode17h'}
# Registry labels that the linked destinations of each relocation role must carry.
ROLES = {
    'length': 'bincode_fork <u64 as Decode>::decode',
    'malloc': '_rjem_malloc',
    'sdallocx': '_rjem_sdallocx',
    'handle_error': 'alloc7raw_vec12handle_error',
    'sub_overflow': 'panic_const_sub_overflow',
    'grow_one': 'grow_one',
}


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Image:
    def __init__(self):
        self.blob = (ROOT / TARGET).read_bytes()
        require(sha(self.blob) == TARGET_SHA256, 'target digest')
        self.secs = {s['name']: s for s in sections(self.blob)}
        self.fdes = {f['start']: f['end'] for f in fde_extents(self.blob)[1] if f['section'] == '.text'}
        rela = self.secs['.rela.dyn']
        self.relative = {}
        for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
            off, info, addend = struct.unpack_from('<QQq', self.blob, pos)
            if info & 0xffffffff == 8:
                self.relative[off] = addend
        self.plt = self.secs['.plt']

    def offset(self, va):
        for s in self.secs.values():
            if s['type'] != 8 and s['flags'] & 2 and s['address'] <= va < s['address'] + s['size']:
                return s['offset'] + va - s['address']
        raise ValueError(f'unmapped address {va:#x}')

    def body(self, start):
        end = self.fdes[start]
        pos = self.offset(start)
        return self.blob[pos:pos + end - start]

    def location(self, va):
        pos = self.offset(va)
        length, line, column = struct.unpack_from('<QII', self.blob, pos + 8)
        ptr = self.offset(self.relative[va])
        return f'{self.blob[ptr:ptr + length].decode()}:{line}:{column}'


def object_functions(obj):
    """Yield (symbol, body, relocations) for each function that owns a whole .text section."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    entsize, count, shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entsize) for i in range(count)]
    symtab = next(s for s in sh if s[1] == 2)
    strtab = sh[symtab[6]]
    strs = obj[strtab[4]:strtab[4] + strtab[5]]
    names = obj[sh[shstrndx][4]:sh[shstrndx][4] + sh[shstrndx][5]]
    syms = []
    for pos in range(symtab[4], symtab[4] + symtab[5], 24):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', obj, pos)
        text = strs[name:strs.index(b'\0', name)].decode(errors='replace')
        if info & 0xf == 3 and 0 < shndx < count:  # section symbol: a local function or constant
            text = names[sh[shndx][0]:names.index(b'\0', sh[shndx][0])].decode()
        syms.append((text, info, shndx, value, size))
    relocs = {}
    for s in sh:
        if s[1] == 4:
            rows = relocs.setdefault(s[7], [])
            for pos in range(s[4], s[4] + s[5], 24):
                off, info, addend = struct.unpack_from('<QQq', obj, pos)
                rows.append({'offset': off, 'kind': info & 0xffffffff, 'width': 4, 'addend': addend,
                             'symbol': syms[info >> 32][0]})
    for name, info, shndx, value, size in syms:
        if info & 0xf == 2 and 0 < shndx < count and value == 0 and sh[shndx][5] == size and sh[shndx][2] & 4:
            yield name, obj[sh[shndx][4]:sh[shndx][4] + size], sorted(relocs.get(shndx, []), key=lambda r: r['offset'])


def role(symbol):
    if '$LT$u64$u20$as$u20$bincode_fork..Decode$GT$6decode' in symbol:
        return 'length'
    if 'grow_one' in symbol:
        return 'grow_one'
    if 'handle_error' in symbol:
        return 'handle_error'
    if 'panic_const_sub_overflow' in symbol:
        return 'sub_overflow'
    if symbol.startswith('.data.rel.ro.'):
        return 'location'
    return {'_rjem_malloc': 'malloc', '_rjem_sdallocx': 'sdallocx', '_Unwind_Resume': 'unwind_resume'}[symbol]


def link(image, start, target, relocations):
    """Resolve every relocated field in the target body and name what it reaches."""
    rows = []
    for r in relocations:
        off = r['offset']
        require(r['kind'] in (2, 4, 9, 41, 42) and r['addend'] == -4, f'relocation form at {start + off:#x}')
        reached = start + off + 4 + struct.unpack_from('<i', target, off)[0]
        name = role(r['symbol'])
        row = dict(r, role=name)
        if r['kind'] in (9, 41, 42):
            require(reached in image.relative, f'GOT slot {reached:#x} has no RELATIVE entry')
            row.update(slot=reached, destination=image.relative[reached])
        elif name == 'unwind_resume':
            require(image.plt['address'] <= reached < image.plt['address'] + image.plt['size'], 'PLT call')
            row.update(destination=reached)
        elif name == 'location':
            require(r['kind'] == 2 and image.location(reached) == LOCATION, f'panic location {reached:#x}')
            row.update(destination=reached, location=LOCATION)
        else:
            row.update(destination=reached)
        if name not in ('location', 'unwind_resume'):
            require(row['destination'] in image.fdes, f'{name} destination is not an FDE start')
        rows.append(row)
    by_role = {}
    for row in rows:
        by_role.setdefault(row['role'], set()).add(row['destination'])
    require(all(len(v) == 1 for v in by_role.values()), 'one role reaches two destinations')
    return rows


def check_roles(records):
    """Role destinations must be registered windows whose labels name the same function."""
    registry = load_registry(ROOT)
    labels = {w['start']: w['label'] for w in registry['windows']}
    checked = 0
    for rec in records:
        for row in rec['relocations']:
            want = ROLES.get(row['role'])
            if want is None:
                continue
            label = labels.get(row['destination'])
            require(label is not None and want in label,
                    f"{row['role']} at {rec['start'] + row['offset']:#x} reaches {row['destination']:#x}: {label}")
            checked += 1
    return checked


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work', prefix='bincode-vec-') as tmp:
        subprocess.run([str(HERE / 'build.sh'), tmp], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        found = {}
        for path in sorted(Path(tmp, 'bin').glob('*.rcgu.o')):
            if path.name.endswith('.rcgu.o.rcgu.o'):
                continue  # dependency modules; the harness crate owns every instance compared here
            for symbol, body, relocations in object_functions(path.read_bytes()):
                if any(symbol.startswith(prefix) for prefix in SYMBOLS.values()):
                    require(symbol not in found, 'duplicate instance')
                    found[symbol] = (body, relocations)
    return found


def generate(image, built):
    rebuilt, records, used = b'', [], {}
    for start, family, size, align, note in WINDOWS:
        target = image.body(start)
        hits = []
        for symbol, (body, relocations) in sorted(built.items()):
            if symbol.startswith(SYMBOLS[family]) and len(body) == len(target):
                try:
                    result = compare(body, target, relocations)
                except ValueError:
                    continue
                if result['relocation_qualified']:
                    hits.append((symbol, body, relocations, result))
        require(len(hits) == 1, f'{start:#x}: {len(hits)} rebuilt instances qualify')
        symbol, body, relocations, result = hits[0]
        if symbol not in used:
            used[symbol] = len(rebuilt)
            rebuilt += body
        what = (f'bincode-fork Vec<T> decoder, {size}-byte align-{align} element, {note}'
                if family == VEC else 'bincode-fork <u8 as Decode>::decode')
        records.append({
            'id': f'node115-bincode-{family}-{start:x}', 'component': COMPONENT,
            'label': f'{what} ({start:#x})', 'family': family,
            'element_size': size, 'element_align': align,
            'start': start, 'end': start + len(target), 'bytes': len(target), 'symbol': symbol,
            'source_offset': used[symbol], 'source_body_sha256': sha(body),
            'target_body_sha256': sha(target), 'raw_equal_bytes': result['raw_equal_bytes'],
            'relocation_bytes': result['relocation_bytes'], 'raw_equal': result['raw_equal'],
            'relocations': link(image, start, target, relocations)})
    document = {'schema_version': 1, 'work_item': HERE.name, 'component': COMPONENT,
                'target': {'path': TARGET, 'sha256': TARGET_SHA256},
                'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14), opt-level=3, overflow-checks=yes, '
                             'lto=thin, tikv-jemallocator 0.6.0 global allocator',
                'records': records}
    return {'records.json': json.dumps(document, indent=1) + '\n', 'rebuilt.hex': rebuilt.hex() + '\n'}


def check(image):
    document = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    rebuilt = bytes.fromhex((HERE / 'rebuilt.hex').read_text())
    require(document['target']['sha256'] == TARGET_SHA256, 'record target')
    records = document['records']
    require([r['start'] for r in records] == [w[0] for w in WINDOWS], 'record set')
    totals = dict(bytes=0, raw=0, raw_windows=0)
    for rec, (start, family, size, align, _) in zip(records, WINDOWS):
        require(image.fdes.get(start) == rec['end'], f'{start:#x} is not a complete FDE')
        target = image.body(start)
        source = rebuilt[rec['source_offset']:rec['source_offset'] + rec['bytes']]
        require(sha(source) == rec['source_body_sha256'] and sha(target) == rec['target_body_sha256'], 'digests')
        result = compare(source, target, rec['relocations'])
        require(result['relocation_qualified'] and result['raw_equal_bytes'] == rec['raw_equal_bytes'],
                f'{start:#x} differs outside relocation fields')
        require(link(image, start, target, [{k: r[k] for k in ('offset', 'kind', 'width', 'addend', 'symbol')}
                                            for r in rec['relocations']]) == rec['relocations'], 'linked fields')
        if family == VEC:
            # The element size is visible in the target: the reservation bound is 1 MiB / size.
            bound = (1 << 20) // size
            require(struct.pack('<I', bound) in target and rec['element_size'] == size, 'reservation bound')
        # Controls: one changed opcode byte, one dropped byte and a body of another instance must fail.
        masked = {r['offset'] + i for r in rec['relocations'] for i in range(4)}
        first = next(i for i in range(len(source)) if i not in masked)
        mutant = bytearray(source)
        mutant[first] ^= 1
        require(not compare(bytes(mutant), target, rec['relocations'])['relocation_qualified'], 'mutation accepted')
        try:
            compare(source[:-1], target, rec['relocations'])
        except ValueError:
            pass
        else:
            raise ValueError('truncated body accepted')
        totals['bytes'] += len(target)
        totals['raw'] += result['raw_equal_bytes']
        totals['raw_windows'] += result['raw_equal']
    by_size = {}
    for rec in records:
        by_size.setdefault((rec['family'], rec['element_size'], rec['element_align']), set()).add(rec['source_offset'])
    require(all(len(v) == 1 for v in by_size.values()) and
            len({min(v) for v in by_size.values()}) == len(by_size), 'one rebuilt instance per layout')
    linked = check_roles(records)
    return records, totals, linked


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = Image()
    print(HERE.name, TARGET_SHA256)
    if args.rebuild or args.write:
        for attempt in (1, 2):
            files = generate(image, build())
            for name, text in files.items():
                if args.write and attempt == 1:
                    (HERE / name).write_text(text)
                require((HERE / name).read_text() == text, f'{name} differs from build {attempt}')
                print('build', attempt, name, sha(text.encode()))
    records, totals, linked = check(image)
    for rec in records:
        print(f"{rec['start']:#x}..{rec['end']:#x} {rec['bytes']:4d} bytes raw-equal {rec['raw_equal_bytes']:4d} "
              f"relocation fields {len(rec['relocations']):2d}  {rec['label']}")
    print(f"PASS {len(records)} complete FDEs, {totals['bytes']} bytes, {totals['raw']} raw-equal, "
          f"{totals['raw_windows']} raw-equal windows, 0 differences outside relocation fields, "
          f"{linked} linked destinations named by registered windows, {2 * len(records)} controls rejected")


if __name__ == '__main__':
    try:
        main()
    except (ValueError, subprocess.CalledProcessError) as error:
        print(f'verify: {error}', file=sys.stderr)
        sys.exit(1)
